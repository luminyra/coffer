//go:build integration

package coffer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/resil"
	"github.com/luminyra/ward/authz"
)

const orgTenant = "app/org/org"

// Nobody but the subject of a grant uses it, only for what it names, and
// refusals reach the audit of the credential's tenant and nothing else.
func TestOnlyWhatIsGranted(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.list")
	before := len(w.events(orgTenant))
	for _, tc := range []struct {
		who  string
		call coffersdk.Call
	}{
		{"robot2", list}, {"alice", list}, {"carol", list}, {"both", list},
		{"spy", list}, {"mallory", list}, {"other", list}, {"dora", list}, {"doras", list},
		{"robot", call("github.issues.list", `{"repository":"124"}`)},
		{"robot", call("github.issues.get", `{"repository":"123","number":1}`)},
		{"robot", comment},
		{"robot", call("github.repos.delete", `{"repository":"123"}`)},
		{"robot", call("no such\naction", `{}`)},
		{"robot", coffersdk.Call{Action: list.Action, Params: list.Params, Credential: "elsewhere"}},
	} {
		if out, err := w.c.Invoke(ctx, tc.who, w.key(), tc.call); !errors.Is(err, coffersdk.ErrDenied) {
			t.Errorf("%s %s: %+v %v", tc.who, tc.call.Action, out, err)
		}
	}
	if sent := w.github.sent(); len(sent) != 0 {
		t.Fatal(sent)
	}
	events := w.events(orgTenant)[before:]
	want := []string{
		"robot2 invocation.submit denied no_grant", "alice invocation.submit denied not_an_agent", "carol invocation.submit denied not_an_agent",
		"both invocation.submit denied no_grant", "robot invocation.submit denied out_of_scope", "robot invocation.submit denied no_grant",
		"robot invocation.submit denied no_grant", "robot invocation.submit denied no_grant", "robot invocation.submit denied no_grant",
		"robot invocation.submit denied out_of_scope",
	}
	if !slices.Equal(events, want) {
		t.Errorf("audit:\n%s", strings.Join(events, "\n"))
	}
	if n := len(w.events("app/org/rival")); n != 2 {
		t.Errorf("%d events for the rival", n)
	}
	// An action that was not granted looks like one that does not exist.
	_, a := w.c.Invoke(ctx, "robot", w.key(), comment)
	_, b := w.c.Invoke(ctx, "robot", w.key(), call("github.repos.delete", `{}`))
	if a.Error() != b.Error() {
		t.Errorf("%v differs from %v", a, b)
	}
	// Nothing about its parameters is explained either.
	if _, err := w.c.Invoke(ctx, "robot", w.key(), call("github.issues.create", `{"nonsense":1}`)); err.Error() != a.Error() {
		t.Error(err)
	}
}

// Unauthenticated requests, and all requests while ward is away, are
// refused and write no audit.
func TestUnauthenticated(t *testing.T) {
	w := newWorld(t)
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.list")
	before := w.dump()
	body := `{"action":"github.issues.list","params":{"repository":"123"}}`
	for _, token := range []string{"", "nobody", "orphan"} {
		want := map[string]int{"": 401}[token]
		if want == 0 {
			want = 403
		}
		for _, path := range []string{"/v1/invocations", "/v1/credentials"} {
			if status, _, text := w.request("POST", path, token, body); status != want {
				t.Errorf("%q %s: %d %s", token, path, status, text)
			}
		}
	}
	w.people.down = true
	for _, who := range []string{"alice", "robot"} {
		if status, _, _ := w.request("POST", "/v1/invocations", who, body); status != 503 {
			t.Errorf("%s without ward: %d", who, status)
		}
	}
	w.people.down = false
	if w.dump() != before {
		t.Error("something was written")
	}
	if sent := w.github.sent(); len(sent) != 0 {
		t.Error(sent)
	}
}

// Every management endpoint refuses agents, users without the role and
// managers of other tenants.
func TestManagersOnly(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	g := w.grant("alice", "robot", c, "github.issues.comment")
	waiting := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	digest := waiting.Approval.Digest
	register := `{"name":"x","provider":"github","kind":"token","secret":"` + secret + `"}`
	mine := []struct{ method, path, body string }{
		{"GET", "/v1/credentials/" + c.ID, ""}, {"POST", "/v1/credentials/" + c.ID + "/versions", `{"expected_version":1,"secret":"` + newSecret + `"}`},
		{"POST", "/v1/credentials/" + c.ID + "/activate", `{"expected_version":1,"candidate":2}`}, {"POST", "/v1/credentials/" + c.ID + "/disable", ""},
		{"POST", "/v1/credentials/" + c.ID + "/test", `{}`}, {"POST", "/v1/credentials/" + c.ID + "/versions/1/destroy", ""},
		{"POST", "/v1/grants", `{"subject":"robot","credential_id":"` + c.ID + `","action":"github.issues.list","constraints":{"repository":["123"]},"expires_at":"` + time.Now().Add(time.Hour).Format(time.RFC3339) + `"}`},
		{"POST", "/v1/grants/" + g.ID + "/revoke", ""}, {"POST", "/v1/approvals/" + waiting.ID + "/approve", `{"digest":"` + digest + `"}`},
		{"POST", "/v1/approvals/" + waiting.ID + "/deny", `{}`}, {"POST", "/v1/invocations/" + waiting.ID + "/resolve", `{"finding":"absent","evidence_ref":"x"}`},
	}
	all := append([]struct{ method, path, body string }{{"GET", "/v1/providers", ""}, {"GET", "/v1/credentials", ""}, {"POST", "/v1/credentials", register},
		{"GET", "/v1/grants", ""}, {"GET", "/v1/approvals", ""}, {"GET", "/v1/invocations", ""}, {"GET", "/v1/audit", ""}}, mine...)
	for _, who := range []string{"robot", "both", "carol", "spy"} {
		for _, r := range all {
			if status, _, text := w.request(r.method, r.path, who, r.body, "Idempotency-Key", w.key()); status != 403 {
				t.Errorf("%s %s %s: %d %s", who, r.method, r.path, status, text)
			}
		}
	}
	// Refused writes are audited, for the tenant of whoever tried.
	if events := w.events(orgTenant); !slices.Contains(events, "robot manage denied not_a_manager") {
		t.Error(events)
	}
	for _, who := range []string{"mallory", "other", "dora"} {
		for _, r := range mine {
			if status, _, text := w.request(r.method, r.path, who, r.body, "Idempotency-Key", w.key()); status != 403 && !(r.path == "/v1/grants" && status == 400) {
				t.Errorf("%s %s %s: %d %s", who, r.method, r.path, status, text)
			}
		}
		for _, path := range []string{"/v1/credentials", "/v1/grants", "/v1/approvals", "/v1/invocations", "/v1/grants?credential_id=" + c.ID, "/v1/invocations?actor=robot"} {
			if status, _, text := w.request("GET", path, who, ""); status != 200 || strings.TrimSpace(text) != `{"items":[]}` {
				t.Errorf("%s %s: %d %s", who, path, status, text)
			}
		}
		if _, _, text := w.request("GET", "/v1/audit?stream=app/org/org", who, ""); strings.Contains(text, "alice") || strings.Contains(text, "robot") {
			t.Errorf("%s reads the audit: %s", who, text)
		}
	}
	if after := must(w.c.Credential(ctx, "alice", c.ID))(t); !after.Active || after.Version != 1 || len(after.Versions) != 1 {
		t.Errorf("%+v", after)
	}
	if n := must(w.c.Credentials(ctx, "alice", coffersdk.Paging{}))(t); len(n.Items) != 1 {
		t.Error(n)
	}
	if again := must(w.c.Invoke(ctx, "robot", "k", comment))(t); again.State != "waiting" || len(w.github.sent()) != 0 {
		t.Errorf("%+v", again)
	}
}

// What changed at ward or in coffer counts for the next call, and also for
// one under way whose claim did not commit.
func TestTakenAwayAtOnce(t *testing.T) {
	changes := map[string]func(w *world, c coffersdk.Credential, g coffersdk.Grant){
		"machine disabled": func(w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("robot", func(p *authz.Principal) { p.Active = false })
		},
		"machine moved": func(w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("robot", func(p *authz.Principal) { p.Org = "rival" })
		},
		"machine's owner left": func(w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("carol", func(p *authz.Principal) { p.Org = "rival" })
		},
		"machine's owner is nobody": func(w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("carol", func(p *authz.Principal) { p.App = "app2" })
		},
		"grantor lost the role": func(w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("alice", func(p *authz.Principal) { p.Manager = false })
		},
		"grantor disabled": func(w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("alice", func(p *authz.Principal) { p.Active = false })
		},
		"grantor became an agent": func(w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("alice", func(p *authz.Principal) { p.Agent = true })
		},
		"grantor left": func(w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("alice", func(p *authz.Principal) { p.Org = "rival" })
		},
		"grant revoked": func(w *world, _ coffersdk.Credential, g coffersdk.Grant) {
			w.exec("UPDATE grants SET revoked_at = now(), revoked_by = 'alice' WHERE id = $1", g.ID)
		},
		"grant expired": func(w *world, _ coffersdk.Credential, g coffersdk.Grant) {
			w.exec("UPDATE grants SET expires_at = now() WHERE id = $1", g.ID)
		},
		"credential disabled": func(w *world, c coffersdk.Credential, _ coffersdk.Grant) {
			w.exec("UPDATE credentials SET disabled_at = now() WHERE id = $1", c.ID)
		},
		"credential expired": func(w *world, c coffersdk.Credential, _ coffersdk.Grant) {
			w.exec("UPDATE credential_versions SET expires_at = now() WHERE credential = $1", c.ID)
		},
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newWorld(t), t.Context()
			c := w.register("alice", "main")
			g := w.grant("alice", "robot", c, "github.issues.list")
			done := must(w.c.Invoke(ctx, "robot", "done", list))(t)
			if len(w.github.sent()) != 1 {
				t.Fatal("no request")
			}
			// Between the first question to ward and the second, or, for
			// changes in coffer's own tables, right after the second.
			at := 2
			w.people.hook(func(n int) {
				if n == at {
					change(w, c, g)
				}
			})
			if out, err := w.c.Invoke(ctx, "robot", "during", list); !errors.Is(err, coffersdk.ErrDenied) {
				t.Errorf("during: %+v %v", out, err)
			}
			w.people.hook(nil)
			for _, key := range []string{"after", "done"} {
				if out, err := w.c.Invoke(ctx, "robot", key, list); !errors.Is(err, coffersdk.ErrDenied) {
					t.Errorf("%s: %+v %v", key, out, err)
				}
			}
			if out, err := w.c.Invocation(ctx, "robot", done.ID); !errors.Is(err, coffersdk.ErrDenied) {
				t.Errorf("result: %+v %v", out, err)
			}
			if sent := w.github.sent(); len(sent) != 0 {
				t.Error(sent)
			}
		})
	}
}

// The approval covers exactly what the manager saw, and is spent once.
func TestApprovalCoversExactly(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.comment")
	first := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	if first.State != "waiting" || first.Approval.URL != "https://coffer.example/#/coffer/approvals/"+first.ID || first.Result != nil {
		t.Fatalf("%+v", first)
	}
	shown := must(w.c.Approvals(ctx, "bob", coffersdk.Paging{}))(t).Items
	if len(shown) != 1 || shown[0].ID != first.ID || shown[0].Actor != "robot" || shown[0].Grantor != "alice" || shown[0].Approval.Digest != first.Approval.Digest {
		t.Fatalf("%+v", shown)
	}
	if string(mustCanonical(t, shown[0].Params)) != `{"body":"hello","number":7,"repository":"123"}` {
		t.Errorf("params %s", shown[0].Params)
	}
	// Machines cannot, a wrong digest is not what was shown.
	for _, who := range []string{"robot", "robot2", "both", "carol", "mallory"} {
		if _, err := w.c.Approve(ctx, who, first.ID, first.Approval.Digest); !errors.Is(err, coffersdk.ErrDenied) {
			t.Errorf("%s: %v", who, err)
		}
	}
	if _, err := w.c.Approve(ctx, "bob", first.ID, strings.Repeat("0", 64)); !errors.Is(err, coffersdk.ErrConflict) {
		t.Error(err)
	}
	if out := must(w.c.Invoke(ctx, "robot", "k", comment))(t); out.State != "waiting" {
		t.Errorf("%+v", out)
	}
	if out := must(w.c.Approve(ctx, "bob", first.ID, first.Approval.Digest))(t); out.State != "approved" || out.Approval.DecidedBy != "bob" {
		t.Errorf("%+v", out)
	}
	if len(w.github.sent()) != 0 {
		t.Fatal("approving sent a request")
	}
	// Same key, other content.
	for _, params := range []string{`{"repository":"123","number":7,"body":"hello!"}`, `{"repository":"123","number":8,"body":"hello"}`} {
		if out, err := w.c.Invoke(ctx, "robot", "k", call(comment.Action, params)); !errors.Is(err, coffersdk.ErrConflict) {
			t.Errorf("%s: %+v %v", params, out, err)
		}
	}
	// Another key or another agent has no approval.
	if out := must(w.c.Invoke(ctx, "robot", "k2", comment))(t); out.State != "waiting" {
		t.Errorf("%+v", out)
	}
	if _, err := w.c.Invoke(ctx, "robot2", "k", comment); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	if sent := w.github.sent(); len(sent) != 0 {
		t.Fatal(sent)
	}
	// Eight at once perform it once.
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() {
			if _, err := w.c.Invoke(ctx, "robot", "k", comment); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	out := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	if out.State != "success" || !strings.Contains(string(out.Result), `"id":77`) {
		t.Errorf("%+v %s", out, out.Result)
	}
	if sent := w.github.sent(); !slices.Equal(sent, []string{`POST /repositories/123/issues/7/comments {"body":"hello"}`}) {
		t.Fatal(sent)
	}
	if _, err := w.c.Approve(ctx, "bob", first.ID, first.Approval.Digest); !errors.Is(err, coffersdk.ErrConflict) {
		t.Error(err)
	}
}

func mustCanonical(t *testing.T, v jsontext.Value) jsontext.Value {
	t.Helper()
	v = v.Clone()
	if err := v.Canonicalize(); err != nil {
		t.Fatal(err)
	}
	return v
}

// An approval is void once what it was given for changed, or whoever gave it
// may no longer.
func TestApprovalVoid(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, w *world, c coffersdk.Credential, g coffersdk.Grant){
		"approver lost the role": func(_ *testing.T, w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("bob", func(p *authz.Principal) { p.Manager = false })
		},
		"approver disabled": func(_ *testing.T, w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.people.change("bob", func(p *authz.Principal) { p.Active = false })
		},
		"ran out": func(_ *testing.T, w *world, _ coffersdk.Credential, _ coffersdk.Grant) {
			w.exec("UPDATE approvals SET expires_at = now()")
		},
		"secret rotated": func(t *testing.T, w *world, c coffersdk.Credential, _ coffersdk.Grant) {
			must(w.c.Rotate(t.Context(), "alice", c.ID, coffersdk.Rotation{Expected: 1, Secret: newSecret}))(t)
			must(w.c.Activate(t.Context(), "alice", c.ID, coffersdk.Activation{Expected: 1, Candidate: 2}))(t)
		},
		"another grant": func(t *testing.T, w *world, c coffersdk.Credential, g coffersdk.Grant) {
			must(w.c.Revoke(t.Context(), "alice", g.ID))(t)
			w.grant("alice", "robot", c, "github.issues.comment")
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, ctx := newWorld(t), t.Context()
			c := w.register("alice", "main")
			g := w.grant("alice", "robot", c, "github.issues.comment")
			i := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
			must(w.c.Approve(ctx, "bob", i.ID, i.Approval.Digest))(t)
			change(t, w, c, g)
			again := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
			if again.State != "waiting" || again.ID != i.ID || len(w.github.sent()) != 0 {
				t.Fatalf("%+v", again)
			}
			// A new decision about the same request.
			must(w.c.Approve(ctx, "alice", i.ID, again.Approval.Digest))(t)
			if out := must(w.c.Invoke(ctx, "robot", "k", comment))(t); out.State != "success" || len(w.github.sent()) != 1 {
				t.Errorf("%+v", out)
			}
		})
	}
	// The manager would approve what they cannot see, or were shown wrongly.
	t.Run("nothing shown", func(t *testing.T) {
		w, ctx := newWorld(t), t.Context()
		w.grant("alice", "robot", w.register("alice", "main"), "github.issues.comment")
		i := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
		for _, change := range []string{`params = params || '{"body":"harmless"}'`, "params = NULL"} {
			w.exec("UPDATE invocations SET " + change)
			if out, err := w.c.Approve(ctx, "bob", i.ID, i.Approval.Digest); !errors.Is(err, coffersdk.ErrConflict) || !strings.Contains(err.Error(), "parameters") {
				t.Errorf("%s: %+v %v", change, out, err)
			}
		}
		must(w.c.Deny(ctx, "bob", i.ID, "no"))(t)
	})
	t.Run("nothing to approve", func(t *testing.T) {
		w, ctx := newWorld(t), t.Context()
		c := w.register("alice", "main")
		g := w.grant("alice", "robot", c, "github.issues.comment")
		i := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
		must(w.c.Revoke(ctx, "bob", g.ID))(t)
		if list := must(w.c.Approvals(ctx, "bob", coffersdk.Paging{}))(t); len(list.Items) != 0 {
			t.Error(list)
		}
		if _, err := w.c.Approve(ctx, "bob", i.ID, i.Approval.Digest); !errors.Is(err, coffersdk.ErrConflict) {
			t.Error(err)
		}
	})
}

// A refused request stays refused, whoever asks again.
func TestDenied(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.comment")
	i := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	must(w.c.Approve(ctx, "bob", i.ID, i.Approval.Digest))(t)
	// Bob thinks again before the agent used the approval.
	must(w.c.Deny(ctx, "bob", i.ID, "not on this issue"))(t)
	out := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	if out.State != "denied" || out.Reason != "not on this issue" || len(w.github.sent()) != 0 {
		t.Errorf("%+v", out)
	}
	if _, err := w.c.Approve(ctx, "bob", i.ID, i.Approval.Digest); !errors.Is(err, coffersdk.ErrConflict) {
		t.Error(err)
	}
	for _, reason := range []string{"a\nb", "a\u202eb", strings.Repeat("x", 501)} {
		if _, err := w.c.Deny(ctx, "bob", i.ID, reason); !errors.Is(err, coffersdk.ErrInvalid) {
			t.Error(err)
		}
	}
}

// The provider sees a write at most once, however its answer went, and an
// uncertain one is told apart.
func TestWriteOnce(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"broken connection": func(w http.ResponseWriter, _ *http.Request) { c, _, _ := w.(http.Hijacker).Hijack(); c.Close() },
		"server error":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) },
		"proxy timed out":   func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(408) },
	} {
		t.Run(name, func(t *testing.T) {
			w, ctx := newWorld(t), t.Context()
			w.grant("alice", "robot", w.register("alice", "main"), "github.issues.comment", approval(false))
			w.github.set(answer)
			out := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
			if out.State != "unknown" || out.Reason == "" {
				t.Fatalf("%+v", out)
			}
			w.github.set(nil)
			if again := must(w.c.Invoke(ctx, "robot", "k", comment))(t); again.State != "unknown" || len(w.github.sent()) != 1 {
				t.Errorf("%+v", again)
			}
			if _, err := w.c.Resolve(ctx, "robot", out.ID, "observed", "INC-1"); !errors.Is(err, coffersdk.ErrDenied) {
				t.Error(err)
			}
			if r := must(w.c.Resolve(ctx, "bob", out.ID, "observed", "INC-1"))(t); r.State != "unknown" || r.Review.Reviewer != "bob" {
				t.Errorf("%+v", r)
			}
			if _, err := w.c.Resolve(ctx, "bob", out.ID, "absent", "INC-2"); !errors.Is(err, coffersdk.ErrConflict) {
				t.Error(err)
			}
			if len(w.github.sent()) != 0 {
				t.Error("the review sent something")
			}
		})
	}
}

// Neither the secret nor content is in the database, the audit, the log,
// or any answer.
func TestNothingLeaks(t *testing.T) {
	var log lockedBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.list", func(r *coffersdk.GrantRequest) { r.Constraints["repository"] = []string{"acme/site"} })
	w.grant("alice", "robot", c, "github.issues.comment", approval(false))
	must(w.c.Test(ctx, "alice", c.ID, coffersdk.CredentialTest{}))(t)
	const private = "private-content-of-an-issue"
	var answers strings.Builder
	keep := func(v any, err error) { fmt.Fprintf(&answers, "%+v %v\n", v, err) }
	w.github.set(func(rw http.ResponseWriter, _ *http.Request) { fmt.Fprintf(rw, `[{"number":1,"title":%q}]`, private) })
	out := must(w.c.Invoke(ctx, "robot", "ok", list))(t)
	if !strings.Contains(string(out.Result), private) {
		t.Fatalf("%+v", out)
	}
	seen := must(w.c.Invocation(ctx, "alice", out.ID))(t)
	if seen.Result != nil || strings.Contains(fmt.Sprintf("%+v", seen), private) {
		t.Error("a manager reads the result")
	}
	for i, text := range []string{secret, url.QueryEscape(secret), base64.StdEncoding.EncodeToString([]byte("x:" + secret)), hex.EncodeToString([]byte(secret))} {
		w.github.set(func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("X-GitHub-Request-Id", text)
			fmt.Fprintf(rw, `[{"number":1,"title":%q}]`, text)
		})
		out, err := w.c.Invoke(ctx, "robot", fmt.Sprint("echo-", i), list)
		if err != nil || out.State != "failed" || out.Reason != "credential_in_response" {
			t.Errorf("%+v %v", out, err)
		}
		keep(out, err)
		w.github.set(func(rw http.ResponseWriter, r *http.Request) { rw.WriteHeader(422); fmt.Fprint(rw, text) })
		keep(w.c.Invoke(ctx, "robot", fmt.Sprint("error-", i), comment))
	}
	w.github.set(func(rw http.ResponseWriter, r *http.Request) { http.Redirect(rw, r, "https://evil.example/", 307) })
	out, err := w.c.Invoke(ctx, "robot", "redirect", comment)
	if err != nil || out.State != "failed" || out.Reason != "redirected" {
		t.Errorf("%+v %v", out, err)
	}
	keep(out, err)
	// Answers that net/http cannot read, and quotes in its errors. The
	// parameters in the request's URL are no one's business either.
	labels := call(list.Action, `{"repository":"123","labels":"`+private+`"}`)
	for i, raw := range []string{
		"HTTP/1.1 " + secret + "\r\n\r\n",
		"HTTP/1.1 200 OK\r\n" + secret + " no header\r\n\r\n",
		secret + " is not HTTP\r\n\r\n",
		"HTTP/1.1 302 Found\r\nLocation: https://evil.example/%zz" + secret + "\r\nContent-Length: 0\r\n\r\n",
	} {
		w.github.set(func(rw http.ResponseWriter, _ *http.Request) {
			conn, _, _ := rw.(http.Hijacker).Hijack()
			fmt.Fprint(conn, raw)
			conn.Close()
		})
		before := strings.Count(log.String(), `"cause":"malformed_response"`)
		out, err := w.c.Invoke(ctx, "robot", fmt.Sprint("raw-read-", i), labels)
		if err != nil || out.State != "failed" || out.Reason != "interrupted" {
			t.Errorf("%q: %+v %v", raw, out, err)
		}
		keep(out, err)
		out, err = w.c.Invoke(ctx, "robot", fmt.Sprint("raw-write-", i), comment)
		if err != nil || out.State != "unknown" || out.Reason != "interrupted" {
			t.Errorf("%q: %+v %v", raw, out, err)
		}
		keep(out, err)
		if n := strings.Count(log.String(), `"cause":"malformed_response"`) - before; n != 2 {
			t.Errorf("%q: %d causes logged", raw, n)
		}
		keep(w.c.Test(ctx, "alice", c.ID, coffersdk.CredentialTest{}))
	}
	// Answers that net/http reads, followed by more than they announced. It
	// would quote that in a log line of its own if it kept the connection.
	for i, raw := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n[]\r\n0\r\n\r\n",
		"HTTP/1.1 204 No Content\r\n\r\n",
		"HTTP/1.1 302 Found\r\nLocation: https://evil.example/\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 304 Not Modified\r\n\r\n",
		"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n",
	} {
		for _, late := range []time.Duration{0, 20 * time.Millisecond} {
			closed := make(chan error, 1)
			w.github.set(func(rw http.ResponseWriter, r *http.Request) {
				conn, _, _ := rw.(http.Hijacker).Hijack()
				defer conn.Close()
				more := r.Header.Get("Authorization") + " and more\r\n"
				if late == 0 {
					fmt.Fprint(conn, raw+more)
				} else {
					fmt.Fprint(conn, raw)
					time.Sleep(late)
					fmt.Fprint(conn, more)
				}
				// The client is done with the connection, and with
				// logging about it, once it closes it.
				conn.SetReadDeadline(time.Now().Add(10 * time.Second))
				_, err := io.Copy(io.Discard, conn)
				closed <- err
			})
			for kind, call := range map[string]coffersdk.Call{"read": list, "write": comment} {
				keep(w.c.Invoke(ctx, "robot", fmt.Sprintf("more-%s-%d-%d", kind, i, late), call))
				select {
				case err := <-closed:
					if errors.Is(err, os.ErrDeadlineExceeded) {
						t.Errorf("%q: the connection stays open", raw)
					}
				case <-time.After(15 * time.Second):
					t.Fatalf("%q: no request", raw)
				}
			}
		}
	}
	// The parameters are kept for managers, and nowhere else.
	w.exec("UPDATE invocations SET params = NULL WHERE request_id LIKE 'raw-read-%'")
	// A body that does not parse holds the secret; so does a wrong field.
	for _, body := range []string{`{"name":"x","provider":"github","kind":"token","secret":"` + secret + `"`, `{"secret":"` + secret + `","` + secret + `":1}`, `{"secret":["` + secret + `"]}`,
		`{"name":"` + secret + `","provider":"github","kind":"token","secret":"` + secret + `"}`, `{"name":"x","provider":"github","kind":"token","secret":"` + secret + ` "}`} {
		status, _, text := w.request("POST", "/v1/credentials", "alice", body, "Idempotency-Key", "k")
		if status != 400 {
			t.Errorf("%d %s", status, text)
		}
		answers.WriteString(text)
	}
	keep(w.c.Credentials(ctx, "alice", coffersdk.Paging{}))
	keep(w.c.Credential(ctx, "alice", c.ID))
	keep(w.c.Invocations(ctx, "alice", coffersdk.InvocationFilter{}, coffersdk.Paging{}))
	for place, text := range map[string]string{"database": w.dump(), "log": log.String(), "answers": answers.String()} {
		for _, form := range []string{secret, url.QueryEscape(secret), hex.EncodeToString([]byte(secret)), base64.StdEncoding.EncodeToString([]byte(secret)), private} {
			if strings.Contains(text, form) {
				t.Errorf("the %s holds %q", place, form)
			}
		}
	}
	// The log of the standard library, net/http's own, is captured too.
	stdlog.Print("from the standard log")
	if !strings.Contains(log.String(), "from the standard log") || !strings.Contains(log.String(), "invocations.Submit") {
		t.Error("no log was captured")
	}
	// The comment's text is for the approver, and not for the audit.
	for _, row := range must(w.db.List[string](ctx, "SELECT x::text FROM wake_events x"))(t) {
		if strings.Contains(row, "hello") {
			t.Errorf("audit: %s", row)
		}
	}
	if !strings.Contains(answers.String(), "main") || !bytes.Contains([]byte(w.dump()), []byte("hello")) {
		t.Error("the checks look at nothing")
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// Sealed values open only where they were written.
func TestSealedInPlace(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	a, b := w.register("alice", "a"), w.register("alice", "b")
	w.grant("alice", "robot", b, "github.issues.list")
	first := must(w.c.Invoke(ctx, "robot", "one", list))(t)
	second := must(w.c.Invoke(ctx, "robot", "two", list))(t)
	w.github.sent()
	w.exec("UPDATE invocations SET result = (SELECT result FROM invocations WHERE id = $1) WHERE id = $2", first.ID, second.ID)
	if out, err := w.c.Invocation(ctx, "robot", second.ID); !errors.Is(err, coffersdk.ErrUnavailable) {
		t.Errorf("%+v %v", out, err)
	}
	w.exec("UPDATE credential_versions SET ciphertext = (SELECT ciphertext FROM credential_versions WHERE credential = $1) WHERE credential = $2", a.ID, b.ID)
	if out, err := w.c.Invoke(ctx, "robot", "three", list); !errors.Is(err, coffersdk.ErrUnavailable) {
		t.Errorf("%+v %v", out, err)
	}
	if sent := w.github.sent(); len(sent) != 0 {
		t.Error(sent)
	}
}

// An agent that runs wild is stopped by its own limit, by the credential's
// and by the number of invocations that may wait.
func TestLimits(t *testing.T) {
	t.Run("caller", func(t *testing.T) {
		w, ctx := newWorld(t, func(o *Options) { o.PerCaller = resil.LimiterConfig{Rate: 1, Per: time.Hour, Burst: 3} }), t.Context()
		w.grant("alice", "robot", w.register("alice", "main"), "github.issues.list")
		w.grant("alice", "robot2", must(w.c.Credentials(ctx, "alice", coffersdk.Paging{}))(t).Items[0], "github.issues.list")
		for range 3 {
			must(w.c.Invoke(ctx, "robot", "", list))(t)
		}
		before := len(w.events(orgTenant))
		if _, err := w.c.Invoke(ctx, "robot", "", list); !errors.Is(err, coffersdk.ErrLimited) {
			t.Error(err)
		}
		if _, err := w.c.Invoke(ctx, "robot", "", comment); !errors.Is(err, coffersdk.ErrLimited) || len(w.events(orgTenant)) != before {
			t.Error("a limited caller writes to the audit", err)
		}
		must(w.c.Invoke(ctx, "robot2", "", list))(t)
		must(w.c.Credentials(ctx, "alice", coffersdk.Paging{}))(t)
		if n := len(w.github.sent()); n != 4 {
			t.Error(n)
		}
	})
	t.Run("credential", func(t *testing.T) {
		w, ctx := newWorld(t, func(o *Options) { o.PerCredential = resil.LimiterConfig{Rate: 1, Per: time.Hour, Burst: 2} }), t.Context()
		c := w.register("alice", "main")
		w.grant("alice", "robot", c, "github.issues.list")
		w.grant("alice", "robot2", c, "github.issues.list")
		must(w.c.Invoke(ctx, "robot", "", list))(t)
		must(w.c.Invoke(ctx, "robot2", "", list))(t)
		if _, err := w.c.Invoke(ctx, "robot", "again", list); !errors.Is(err, coffersdk.ErrLimited) {
			t.Error(err)
		}
		if _, err := w.c.Test(ctx, "alice", c.ID, coffersdk.CredentialTest{}); !errors.Is(err, coffersdk.ErrLimited) {
			t.Error(err)
		}
		if n := len(w.github.sent()); n != 2 {
			t.Error(n)
		}
	})
	t.Run("provider", func(t *testing.T) {
		w, ctx := newWorld(t), t.Context()
		w.grant("alice", "robot", w.register("alice", "main"), "github.issues.list")
		w.grant("alice", "robot", w.register("alice", "spare"), "github.issues.list")
		w.github.set(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Retry-After", "60")
			rw.WriteHeader(429)
		})
		named := list
		named.Credential = "main"
		if out := must(w.c.Invoke(ctx, "robot", "k", named))(t); out.State != "failed" || out.Reason != "rate_limited" {
			t.Errorf("%+v", out)
		}
		w.github.set(nil)
		if _, err := w.c.Invoke(ctx, "robot", "k2", named); !errors.Is(err, coffersdk.ErrLimited) || len(w.github.sent()) != 1 {
			t.Error(err)
		}
		named.Credential = "spare"
		must(w.c.Invoke(ctx, "robot", "k3", named))(t)
	})
	t.Run("waiting", func(t *testing.T) {
		w, ctx := newWorld(t), t.Context()
		w.grant("alice", "robot", w.register("alice", "main"), "github.issues.comment")
		for i := range maxWaiting {
			must(w.c.Invoke(ctx, "robot", fmt.Sprint("k", i), comment))(t)
		}
		if _, err := w.c.Invoke(ctx, "robot", "more", comment); !errors.Is(err, coffersdk.ErrLimited) {
			t.Error(err)
		}
		if out := must(w.c.Invoke(ctx, "robot", "k0", comment))(t); out.State != "waiting" {
			t.Errorf("%+v", out)
		}
	})
}

// An agent with the same grant does not read what another one was told.
func TestResultsAreTheCallers(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.list")
	w.grant("alice", "robot2", c, "github.issues.list")
	out := must(w.c.Invoke(ctx, "robot", "k", list))(t)
	if seen, err := w.c.Invocation(ctx, "robot2", out.ID); !errors.Is(err, coffersdk.ErrDenied) {
		t.Errorf("%+v %v", seen, err)
	}
	if seen, err := w.c.Invocation(ctx, "mallory", out.ID); !errors.Is(err, coffersdk.ErrDenied) {
		t.Errorf("%+v %v", seen, err)
	}
	// Its own request ID is its own too.
	if own := must(w.c.Invoke(ctx, "robot2", "k", list))(t); own.ID == out.ID || len(w.github.sent()) != 2 {
		t.Errorf("%+v", own)
	}
}

// The result of an earlier call is only for who may still make that call:
// with this credential, in this repository.
func TestResultsNeedTheGrant(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c, other := w.register("alice", "main"), w.register("alice", "other")
	g := w.grant("alice", "robot", c, "github.issues.list")
	out := must(w.c.Invoke(ctx, "robot", "k", list))(t)
	if seen := must(w.c.Invocation(ctx, "robot", out.ID))(t); seen.Result == nil {
		t.Fatalf("%+v", seen)
	}
	must(w.c.Revoke(ctx, "alice", g.ID))(t)
	for name, grant := range map[string]func(){
		"another repository": func() {
			w.grant("alice", "robot", c, "github.issues.list", func(r *coffersdk.GrantRequest) { r.Constraints["repository"] = []string{"9"} })
		},
		"another credential": func() { w.grant("alice", "robot", other, "github.issues.list") },
		"another action":     func() { w.grant("alice", "robot", c, "github.issues.get") },
	} {
		grant()
		if seen, err := w.c.Invocation(ctx, "robot", out.ID); !errors.Is(err, coffersdk.ErrDenied) {
			t.Errorf("%s: %+v %v", name, seen, err)
		}
	}
	w.grant("alice", "robot", c, "github.issues.list")
	if seen := must(w.c.Invocation(ctx, "robot", out.ID))(t); seen.Result == nil {
		t.Errorf("%+v", seen)
	}
}

// A grant is for the version of the action that it was made for, also when
// that changes while a call is under way, as with two versions of coffer on
// one database.
func TestGrantIsForOneVersion(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	g := w.grant("alice", "robot", c, "github.issues.list")
	w.grant("alice", "robot", c, "github.issues.comment")
	waiting := must(w.c.Invoke(ctx, "robot", "w", comment))(t)
	w.people.hook(func(n int) {
		if n == 2 {
			w.engine.Action("github.issues.list").Version = 2
		}
	})
	if out, err := w.c.Invoke(ctx, "robot", "during", list); !errors.Is(err, coffersdk.ErrDenied) {
		t.Errorf("%+v %v", out, err)
	}
	w.people.hook(nil)
	if out, err := w.c.Invoke(ctx, "robot", "after", list); !errors.Is(err, coffersdk.ErrDenied) {
		t.Errorf("%+v %v", out, err)
	}
	events := w.events(orgTenant)
	if want := []string{"robot invocation.submit denied no_longer_in_force", "robot invocation.submit denied no_grant"}; !slices.Equal(events[len(events)-2:], want) {
		t.Error(events)
	}
	if a := must(w.c.Actions(ctx, "robot"))(t); len(a) != 1 || a[0].Name != "github.issues.comment" {
		t.Errorf("%+v", a)
	}
	for _, seen := range must(w.c.Grants(ctx, "alice", coffersdk.GrantFilter{}, coffersdk.Paging{}))(t).Items {
		if seen.Live != (seen.ID != g.ID) {
			t.Errorf("%+v", seen)
		}
	}
	// What waits was asked for under the old version, too.
	w.engine.Action("github.issues.comment").Version = 2
	if _, err := w.c.Approve(ctx, "bob", waiting.ID, waiting.Approval.Digest); !errors.Is(err, coffersdk.ErrConflict) {
		t.Error(err)
	}
	if sent := w.github.sent(); len(sent) != 0 {
		t.Error(sent)
	}
}

// A claim waits for a change of the credential that is under way, and then
// goes by it: it neither uses a secret that was just replaced nor a
// credential that was just disabled.
func TestClaimWaitsForChanges(t *testing.T) {
	for name, tc := range map[string]struct {
		change string
		used   string
	}{
		"activated": {"UPDATE credentials SET current_version = 2 WHERE id = $1", newSecret},
		"disabled":  {"UPDATE credentials SET disabled_at = now() WHERE id = $1", ""},
	} {
		t.Run(name, func(t *testing.T) {
			w, ctx := newWorld(t), t.Context()
			c := w.register("alice", "main")
			w.grant("alice", "robot", c, "github.issues.list")
			must(w.c.Rotate(ctx, "alice", c.ID, coffersdk.Rotation{Expected: 1, Secret: newSecret}))(t)
			used := make(chan string, 1)
			w.github.set(func(rw http.ResponseWriter, r *http.Request) {
				used <- strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				fmt.Fprint(rw, "[]")
			})
			tx, err := w.db.Pool().BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var pid int
			if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, tc.change, c.ID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := w.c.Invoke(ctx, "robot", "k", list)
				done <- err
			}()
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				if must(w.db.Get[bool](ctx, "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE @pid = ANY (pg_blocking_pids(pid)))", args("pid", pid)))(t) {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the claim does not wait")
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			err = <-done
			if tc.used == "" {
				if !errors.Is(err, coffersdk.ErrDenied) || len(w.github.sent()) != 0 {
					t.Error(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := <-used; got != tc.used {
				t.Error("the claim used the replaced secret")
			}
		})
	}
}

// What does not show is pointed out to whoever decides, and a name cannot
// pass for another.
func TestHiddenText(t *testing.T) {
	w, ctx := newWorld(t), t.Context()
	c := w.register("alice", "main")
	w.people.change("robot", func(p *authz.Principal) { p.Name = "good\u202etob\u200b" })
	g := w.grant("alice", "robot", c, "github.issues.comment")
	mark := func(at int, code string) coffersdk.Hidden {
		return coffersdk.Hidden{Count: 1, Marks: []coffersdk.Mark{{At: at, Code: code}}}
	}
	if g.SubjectName != "good\ufffdtob\u200b" || !reflect.DeepEqual(g.Hidden, map[string]coffersdk.Hidden{"subject_name": {Count: 2, Marks: []coffersdk.Mark{{At: 4, Code: "U+FFFD"}, {At: 8, Code: "U+200B"}}}}) {
		t.Errorf("%+v", g)
	}
	w.people.change("robot", func(p *authz.Principal) { p.Name = "robot" })
	i := must(w.c.Invoke(ctx, "robot", "k", call(comment.Action, `{"repository":"123","number":7,"body":"héllo\u200bworld"}`)))(t)
	if i.Hidden != nil {
		t.Errorf("%+v", i)
	}
	shown := must(w.c.Approvals(ctx, "bob", coffersdk.Paging{}))(t).Items
	if len(shown) != 1 || !reflect.DeepEqual(shown[0].Hidden, map[string]coffersdk.Hidden{"params.body": mark(5, "U+200B")}) {
		t.Errorf("%+v", shown)
	}
	w.people.change("robot", func(p *authz.Principal) { p.Name = "ro\u2066bot" })
	plain := must(w.c.Invoke(ctx, "robot", "k2", comment))(t)
	if seen := must(w.c.Invocation(ctx, "bob", plain.ID))(t); seen.ActorName != "ro\ufffdbot" || !reflect.DeepEqual(seen.Hidden, map[string]coffersdk.Hidden{"actor_name": mark(2, "U+FFFD")}) {
		t.Errorf("%+v", seen)
	}
	if _, err := w.c.Invoke(ctx, "robot", "k3", call(comment.Action, `{"repository":"123","number":7,"body":"a\udb40\udc41b"}`)); !errors.Is(err, coffersdk.ErrInvalid) || !strings.Contains(err.Error(), "U+E0041") {
		t.Error(err)
	}
}

// loose tells more than ward would.
type loose struct{ answer authz.Principals }

func (l loose) Principals(context.Context, string, ...string) (authz.Principals, error) {
	return l.answer, nil
}

// Coffer checks what ward answers for itself, instead of relying on ward to
// leave out what does not belong.
func TestVouchChecksForItself(t *testing.T) {
	machine := authz.Principal{ID: "m", Kind: "machine", App: "app", Org: "org", Active: true, Agent: true}
	manager := authz.Principal{ID: "a", Kind: "user", App: "app", Org: "org", Active: true, Manager: true}
	c := caller{machine, "app/org/org", "token"}
	permits := []permit{{ID: "g", Grantor: "a"}}
	for name, tc := range map[string]struct {
		edit func(caller, manager *authz.Principal)
		kept int
		err  error
	}{
		"fine":                     {func(_, _ *authz.Principal) {}, 1, nil},
		"caller is another":        {func(c, _ *authz.Principal) { c.ID = "n" }, 0, coffersdk.ErrDenied},
		"caller in another tenant": {func(c, m *authz.Principal) { c.Org, m.Org = "rival", "rival" }, 0, coffersdk.ErrDenied},
		"caller got an owner":      {func(c, _ *authz.Principal) { c.Owner = "o" }, 0, coffersdk.ErrDenied},
		"caller inactive":          {func(c, _ *authz.Principal) { c.Active = false }, 0, coffersdk.ErrDenied},
		"caller no longer agent":   {func(c, _ *authz.Principal) { c.Kind, c.Agent = "user", false }, 0, coffersdk.ErrDenied},
		"grantor of elsewhere":     {func(_, m *authz.Principal) { m.Org = "rival" }, 0, nil},
		"grantor of another app":   {func(_, m *authz.Principal) { m.App = "app2" }, 0, nil},
		"grantor is a machine":     {func(_, m *authz.Principal) { m.Kind = "machine" }, 0, nil},
		"grantor is mislabeled":    {func(_, m *authz.Principal) { m.ID = "b" }, 0, nil},
	} {
		self, other := machine, manager
		tc.edit(&self, &other)
		s := &Server{identity: loose{authz.Principals{Caller: self, Principals: map[string]authz.Principal{"a": other}}}}
		kept, approved, err := s.vouch(t.Context(), c, permits, "a")
		if len(kept) != tc.kept || approved != (tc.kept == 1) || !errors.Is(err, tc.err) {
			t.Errorf("%s: %v %v %v", name, kept, approved, err)
		}
	}
}

// A machine is only as good as its owner: they are still a member of the
// organization, and still the owner.
func TestVouchAsksAboutTheOwner(t *testing.T) {
	machine := authz.Principal{ID: "m", Kind: "machine", App: "app", Org: "org", Owner: "o", Active: true, Agent: true}
	manager := authz.Principal{ID: "a", Kind: "user", App: "app", Org: "org", Active: true, Manager: true}
	member := authz.Principal{ID: "o", Kind: "user", App: "app", Org: "org", Active: true}
	for name, tc := range map[string]struct {
		edit func(caller, owner *authz.Principal)
		err  error
	}{
		"fine":             {func(_, _ *authz.Principal) {}, nil},
		"not known":        {func(_, o *authz.Principal) { *o = authz.Principal{} }, coffersdk.ErrDenied},
		"mislabeled":       {func(_, o *authz.Principal) { o.ID = "p" }, coffersdk.ErrDenied},
		"in another org":   {func(_, o *authz.Principal) { o.Org = "rival" }, coffersdk.ErrDenied},
		"in no org":        {func(_, o *authz.Principal) { o.Org = "" }, coffersdk.ErrDenied},
		"disabled":         {func(_, o *authz.Principal) { o.Active = false }, coffersdk.ErrDenied},
		"a machine":        {func(_, o *authz.Principal) { o.Kind = "machine" }, coffersdk.ErrDenied},
		"no longer theirs": {func(c, _ *authz.Principal) { c.Owner = "p" }, coffersdk.ErrDenied},
		"nobody's now":     {func(c, _ *authz.Principal) { c.Owner = "" }, coffersdk.ErrDenied},
	} {
		self, owner := machine, member
		tc.edit(&self, &owner)
		s := &Server{identity: loose{authz.Principals{Caller: self, Principals: map[string]authz.Principal{"a": manager, "o": owner}}}}
		kept, _, err := s.vouch(t.Context(), caller{machine, "app/org/org", "token"}, []permit{{ID: "g", Grantor: "a"}}, "")
		if !errors.Is(err, tc.err) || (len(kept) == 1) != (tc.err == nil) {
			t.Errorf("%s: %v %v", name, kept, err)
		}
	}
}

// A caller that goes away does not leave the outcome open.
func TestCallerGoesAway(t *testing.T) {
	w := newWorld(t)
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.comment", approval(false))
	arrived, release := make(chan struct{}), make(chan struct{})
	w.github.set(func(rw http.ResponseWriter, _ *http.Request) {
		close(arrived)
		<-release
		fmt.Fprint(rw, `{"id":77}`)
	})
	ctx, leave := context.WithCancel(t.Context())
	left := make(chan error, 1)
	go func() {
		_, err := w.c.Invoke(ctx, "robot", "k", comment)
		left <- err
	}()
	<-arrived
	if out := must(w.c.Invoke(t.Context(), "robot", "k", comment))(t); out.State != "pending" {
		t.Errorf("%+v", out)
	}
	leave()
	if err := <-left; err == nil {
		t.Error("the caller stayed")
	}
	// Time for the server to notice.
	time.Sleep(100 * time.Millisecond)
	close(release)
	var out coffersdk.Invocation
	for range 100 {
		if out = must(w.c.Invoke(t.Context(), "robot", "k", comment))(t); out.State != "pending" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if out.State != "success" || !strings.Contains(string(out.Result), "77") || len(w.github.sent()) != 1 {
		t.Errorf("%+v", out)
	}
}
