//go:build integration

package coffer

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/cask/casktest"
	"github.com/luminyra/coffer/internal/adapter/action"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
)

const (
	secret    = "test-only_credential+/=0123456789"
	newSecret = "test-only_replacement+/=0123456789"
)

// people is a ward for tests: principals by ID, whose ID is also their
// token. It answers by ward's rules about who may know of whom.
type people struct {
	mu   sync.Mutex
	all  map[string]authz.Principal
	down bool
	// before runs at the start of each question, with its number.
	before func(n int)
	asked  int
}

func (p *people) Principals(_ context.Context, token string, ids ...string) (authz.Principals, error) {
	p.mu.Lock()
	p.asked++
	n, before := p.asked, p.before
	p.mu.Unlock()
	if before != nil {
		before(n)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return authz.Principals{}, authz.ErrUnavailable
	}
	if len(ids) > authz.MaxPrincipals {
		return authz.Principals{}, authz.ErrInvalid
	}
	self, ok := p.all[token]
	if !ok || !self.Active {
		return authz.Principals{}, authz.ErrDenied
	}
	out := authz.Principals{Caller: self, Principals: map[string]authz.Principal{}}
	for _, id := range ids {
		q, ok := p.all[id]
		switch {
		case !ok || q.App != self.App || q.Org != self.Org:
		case self.Org != "", q.ID == self.ID, q.ID == self.Owner, q.Owner != "" && (q.Owner == self.ID || q.Owner == self.Owner):
			out.Principals[id] = q
		}
	}
	return out, nil
}

func (p *people) change(id string, f func(*authz.Principal)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	q := p.all[id]
	f(&q)
	p.all[id] = q
}

func (p *people) hook(f func(n int)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.before, p.asked = f, 0
}

func newPeople() *people {
	p := &people{all: map[string]authz.Principal{}}
	user := func(id, app, org string, manager, agent bool) {
		p.all[id] = authz.Principal{ID: id, Kind: authz.KindUser, Name: "Name of " + id, App: app, Org: org, Active: true, Manager: manager, Agent: agent}
	}
	machine := func(id, app, org, owner string) {
		p.all[id] = authz.Principal{ID: id, Kind: authz.KindMachine, Name: "Name of " + id, App: app, Org: org, Owner: owner, OwnerActive: true, MachineKind: "agent", Active: true, Agent: true}
	}
	user("alice", "app", "org", true, false)
	user("bob", "app", "org", true, false)
	user("carol", "app", "org", false, false)
	// Has both roles, and may do only what an agent may.
	user("both", "app", "org", true, true)
	// Carol owns robot; robot2 is the organization's own.
	machine("robot", "app", "org", "carol")
	machine("robot2", "app", "org", "")
	user("mallory", "app", "rival", true, false)
	machine("spy", "app", "rival", "")
	user("other", "app2", "org", true, false)
	user("dora", "app", "", true, false)
	machine("doras", "app", "", "dora")
	user("eve", "app", "", true, false)
	machine("eves", "app", "", "eve")
	machine("orphan", "app", "", "")
	return p
}

// github is a fake GitHub that counts the requests it gets.
type github struct {
	mu       sync.Mutex
	requests []string
	answer   http.HandlerFunc
	server   *httptest.Server
	// transport has the settings of a running coffer's.
	transport *http.Transport
}

func newGitHub(t testing.TB) *github {
	g := &github{transport: action.NewTransport()}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		g.mu.Lock()
		g.requests = append(g.requests, strings.TrimSpace(r.Method+" "+r.URL.RequestURI()+" "+string(body)))
		answer := g.answer
		g.mu.Unlock()
		if auth := r.Header.Get("Authorization"); auth != "Bearer "+secret && auth != "Bearer "+newSecret {
			t.Errorf("authorization %q", auth)
		}
		if answer != nil {
			answer(w, r)
			return
		}
		switch {
		case r.URL.Path == "/repos/acme/site":
			fmt.Fprint(w, `{"id":123,"full_name":"Acme/Site"}`)
		case strings.HasPrefix(r.URL.Path, "/repos/"):
			w.WriteHeader(404)
		case r.URL.Path == "/rate_limit":
			fmt.Fprint(w, "{}")
		case r.Method == "POST":
			w.WriteHeader(201)
			fmt.Fprint(w, `{"id":77,"number":9,"html_url":"https://github.com/acme/site/issues/9"}`)
		default:
			fmt.Fprint(w, `[{"number":2,"title":"first","state":"open","body":"left out"}]`)
		}
	}))
	t.Cleanup(g.server.Close)
	return g
}

func (g *github) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host != "https://api.github.com" {
		return nil, fmt.Errorf("a request to %s", r.URL)
	}
	at, _ := url.Parse(g.server.URL)
	there := r.Clone(r.Context())
	there.URL.Scheme, there.URL.Host = at.Scheme, at.Host
	return g.transport.RoundTrip(there)
}

func (g *github) set(answer http.HandlerFunc) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.answer = answer
}

// sent returns the requests since the last call.
func (g *github) sent() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := g.requests
	g.requests = nil
	return out
}

// world is a coffer on a schema of its own, with fakes around it.
type world struct {
	*Server
	t      testing.TB
	c      *coffersdk.Client
	url    string
	people *people
	github *github
	n      int
}

func newWorld(t testing.TB, options ...func(*Options)) *world {
	t.Helper()
	keys, err := safe.ParseKeyring(safe.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, people: newPeople(), github: newGitHub(t)}
	o := Options{DB: casktest.Open(t, "COFFER_TEST_DATABASE_URL", nil), Identity: w.people, Keys: keys, DigestKey: bytes.Repeat([]byte{3}, 32),
		Transport: w.github, ConsoleURL: "https://coffer.example/"}
	for _, f := range options {
		f(&o)
	}
	if w.Server, err = New(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(w.Handler())
	t.Cleanup(web.Close)
	w.url = web.URL
	if w.c, err = coffersdk.New(web.URL); err != nil {
		t.Fatal(err)
	}
	return w
}

func must[T any](v T, err error) func(testing.TB) T {
	return func(t testing.TB) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func (w *world) key() string { w.n++; return fmt.Sprintf("key-%d", w.n) }

func (w *world) register(who, name string) coffersdk.Credential {
	w.t.Helper()
	return must(w.c.Register(w.t.Context(), who, w.key(), coffersdk.Registration{Name: name, Provider: "github", Kind: "token", Secret: secret}))(w.t)
}

func (w *world) grant(who, subject string, c coffersdk.Credential, action string, edit ...func(*coffersdk.GrantRequest)) coffersdk.Grant {
	w.t.Helper()
	in := coffersdk.GrantRequest{Subject: subject, Credential: c.ID, Action: action, Constraints: map[string][]string{"repository": {"123"}}, ExpiresAt: time.Now().Add(time.Hour)}
	for _, f := range edit {
		f(&in)
	}
	return must(w.c.Grant(w.t.Context(), who, w.key(), in))(w.t)
}

func approval(v bool) func(*coffersdk.GrantRequest) {
	return func(r *coffersdk.GrantRequest) { r.Approval = &v }
}

func call(action, params string) coffersdk.Call {
	return coffersdk.Call{Action: action, Params: jsontext.Value(params)}
}

var (
	list    = call("github.issues.list", `{"repository":"123"}`)
	comment = call("github.issues.comment", `{"repository":"123","number":7,"body":"hello"}`)
)

func (w *world) exec(query string, args ...any) {
	w.t.Helper()
	if _, err := w.db.Pool().ExecContext(w.t.Context(), query, args...); err != nil {
		w.t.Fatal(err)
	}
}

// events returns the audit of a tenant, oldest first, as "actor action
// outcome reason".
func (w *world) events(tenant string) []string {
	w.t.Helper()
	page := must(w.audit.Query(w.t.Context(), wake.Query{Stream: tenant, Limit: 1000, Ascending: true}))(w.t)
	var out []string
	for _, e := range page.Events {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s %s %s", e.Actor.ID, e.Action, e.Outcome, e.Reason)))
	}
	return out
}

// request makes a raw request.
func (w *world) request(method, path, token, body string, headers ...string) (int, http.Header, string) {
	w.t.Helper()
	r, err := http.NewRequestWithContext(w.t.Context(), method, w.url+path, strings.NewReader(body))
	if err != nil {
		w.t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(data)
}

// dump returns every row of every table as text.
func (w *world) dump() string {
	w.t.Helper()
	var b strings.Builder
	for _, table := range must(w.db.List[string](w.t.Context(), "SELECT table_name::text FROM information_schema.tables WHERE table_schema = current_schema()"))(w.t) {
		for _, row := range must(w.db.List[string](w.t.Context(), "SELECT x::text FROM "+table+" x"))(w.t) {
			b.WriteString(row + "\n")
		}
	}
	return b.String()
}

func args(name string, value any) cask.Args { return cask.Args{name: value} }
