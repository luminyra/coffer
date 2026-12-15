//go:build integration

package coffer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	osexec "os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/examples/aha"
	"github.com/luminyra/coffer/sdk"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
)

func database(t *testing.T) *cask.DB {
	t.Helper()
	dsn, err := url.Parse(os.Getenv("COFFER_TEST_DATABASE_URL"))
	if err != nil || dsn.Host == "" {
		t.Fatal("run sh integration.sh")
	}
	open := func() *cask.DB {
		db, err := cask.Open("pgx", cask.PoolConfig{URL: dsn.String()}, cask.Config{Dialect: cask.Postgres})
		if err != nil {
			t.Fatal("test database unavailable")
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	admin := open()
	schema := "test_" + strings.ReplaceAll(uuid.NewV7().String(), "-", "")
	if _, err := admin.Pool().ExecContext(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Pool().ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	})
	q := dsn.Query()
	q.Set("search_path", schema)
	dsn.RawQuery = q.Encode()
	return open()
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCredentialLifecycle(t *testing.T) {
	ctx := t.Context()
	iam, db := database(t), database(t)
	if err := iam.Migrate(ctx, os.DirFS(os.Getenv("WARD_MIGRATIONS"))); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := iam.Pool().ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	id := func() string { return uuid.NewV7().String() }
	app, org, user, agent, otherOrg, otherApp := id(), id(), id(), id(), id(), id()
	exec("INSERT INTO pools VALUES ($1)", app)
	exec("INSERT INTO apps(id,name,created_at,pool_id) VALUES ($1,'test',now(),$1),($2,'other',now(),$1)", app, otherApp)
	exec("INSERT INTO organizations VALUES ($1,$2,'demo',now()),($3,$2,'other',now())", org, app, otherOrg)
	for _, u := range []string{user, agent} {
		exec("INSERT INTO users(id,pool_id,display_name,password_hash,status,created_at,updated_at,version) VALUES ($1,$2,'demo','x','active',now(),now(),1)", u, app)
		exec("INSERT INTO organization_members VALUES ($1,$2,'credential_admin',now()),($3,$2,'credential_admin',now())", org, u, otherOrg)
	}
	exec("INSERT INTO app_roles VALUES ($1,$2,'agent'),($3,$2,'agent')", app, agent, otherApp)
	a := authz.Actor{User: agent, App: app, Org: org, Session: id()}
	auth := func(_ context.Context, token string) (authz.Actor, error) {
		x := a
		switch token {
		case "alice":
			x.User = user
		case "agent":
		case "otherOrg":
			x.Org = otherOrg
		case "otherApp":
			x.App = otherApp
		default:
			return authz.Actor{}, authz.ErrDenied
		}
		return x, nil
	}
	web := httptest.NewUnstartedServer(nil)
	handler, err := authz.Handler(iam.Pool(), auth, "http://"+web.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ward := httptest.NewServer(handler)
	defer ward.Close()
	client, err := authz.NewClient(ward.URL)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := safe.GenerateKey()
	keys, err := safe.ParseKeyring(oldKey)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(ctx, db, client, keys, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const secret = "test-only-github-credential"
	var count atomic.Int32
	var drop atomic.Bool
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Method != "GET" || r.URL.RequestURI() != "/repositories/123/issues" || r.Header.Get("Authorization") != "Bearer "+secret {
			t.Error("unexpected upstream request")
			w.WriteHeader(400)
			return
		}
		if drop.Load() {
			w.Write([]byte("["))
			return
		}
		fmt.Fprintf(w, `[{"number":2,"state":"open","title":"first","body":%q},{"number":3,"pull_request":{}}]`, secret)
	}))
	defer mock.Close()
	endpoint, _ := url.Parse(mock.URL)
	s.github.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "api.github.com" || r.URL.Scheme != "https" {
			t.Error("unexpected target")
		}
		rr := r.Clone(r.Context())
		rr.URL.Host, rr.URL.Scheme = endpoint.Host, endpoint.Scheme
		return http.DefaultTransport.RoundTrip(rr)
	})
	web.Config.Handler = s.Handler()
	web.Start()
	defer web.Close()
	c, err := sdk.New(web.URL)
	if err != nil {
		t.Fatal(err)
	}
	m, err := c.Register(ctx, "alice", "reg", secret)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := c.Register(ctx, "alice", "reg", secret); err != nil || again != m {
		t.Fatal(again, err)
	}
	if _, err := c.Register(ctx, "alice", "reg", "other"); !errors.Is(err, sdk.ErrConflict) {
		t.Fatal(err)
	}
	if _, err := c.Describe(ctx, "agent", m.ID); !errors.Is(err, sdk.ErrDenied) {
		t.Fatal(err)
	}
	scope := authz.Scope{Target: "coffer", Action: authz.Issues, Repository: "123", Resource: m.ID}
	grant := func(approval bool) authz.Grant {
		t.Helper()
		g, err := client.Create(ctx, "alice", authz.Request{Scope: scope, Subject: agent, Approval: approval, Expires: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	expired := grant(false)
	exec("UPDATE ward_delegations SET expires_at=now() WHERE id=$1", expired.ID)
	if _, err := c.Invoke(ctx, "agent", m.ID, "expired", sdk.Invocation{Grant: expired.ID, Repository: "123"}); !errors.Is(err, sdk.ErrDenied) {
		t.Fatal(err)
	}
	g := grant(false)
	input := sdk.Invocation{Grant: g.ID, Repository: "123"}
	denied := func(token string, in sdk.Invocation) {
		t.Helper()
		if _, err := c.Invoke(ctx, token, m.ID, "blocked", in); !errors.Is(err, sdk.ErrDenied) {
			t.Fatalf("%s: %v", token, err)
		}
	}
	for _, token := range []string{"otherOrg", "otherApp", "fake", "alice"} {
		denied(token, input)
	}
	wrong := input
	wrong.Repository = "124"
	denied("agent", wrong)
	if count.Load() != 0 {
		t.Fatal("unauthorized request")
	}
	op, err := c.Invoke(ctx, "agent", m.ID, "req", input)
	if err != nil || len(op.Issues) != 1 || op.Issues[0].Title != "first" {
		t.Fatal(op, err)
	}
	if summary, err := c.Operation(ctx, "agent", op.ID); err != nil || summary.State != "success" {
		t.Fatal(summary, err)
	}
	// Simulate an interrupted claim with no upstream result saved.
	if _, err = db.Pool().Exec("UPDATE operations SET state='pending',result=NULL,started_at=now()-interval '2 minutes' WHERE id=$1", op.ID); err != nil {
		t.Fatal(err)
	}
	stale, err := c.Operation(ctx, "agent", op.ID)
	if err != nil || stale.State != "unknown" {
		t.Fatal(stale, err)
	}
	replay, err := c.Invoke(ctx, "agent", m.ID, "req", input)
	if err != nil || replay.State != stale.State || count.Load() != 1 {
		t.Fatal(replay, err)
	}
	rows, err := c.Unresolved(ctx, "alice", m.ID)
	if err != nil || len(rows) != 1 || rows[0].ID != op.ID {
		t.Fatal(rows, err)
	}
	review := sdk.Review{Operation: op.ID, Finding: "observed", Evidence: "case-1"}
	if err = c.Resolve(ctx, "agent", m.ID, review); !errors.Is(err, sdk.ErrDenied) {
		t.Fatal(err)
	}
	if err = c.Resolve(ctx, "alice", m.ID, review); err != nil {
		t.Fatal(err)
	}
	if err = c.Resolve(ctx, "alice", m.ID, review); !errors.Is(err, sdk.ErrConflict) {
		t.Fatal(err)
	}
	if rows, err = c.Unresolved(ctx, "alice", m.ID); err != nil || len(rows) != 0 {
		t.Fatal(rows, err)
	}
	// A late upstream completion wins regardless of administrative review.
	if _, err = db.Pool().Exec("UPDATE operations SET state='success' WHERE id=$1", op.ID); err != nil {
		t.Fatal(err)
	}
	if final, err := c.Operation(ctx, "agent", op.ID); err != nil || final.State != "success" {
		t.Fatal(final, err)
	}
	// Race a review against authoritative completion on a separate claim.
	competing := id()
	if _, err = db.Pool().Exec(`INSERT INTO operations(id,tenant,actor,grant_id,decision_id,request_id,credential,version,repository,state,started_at)
 SELECT $1,tenant,actor,grant_id,decision_id,'race-review',credential,version,repository,'pending',now()-interval '2 minutes'
 FROM operations WHERE id=$2`, competing, op.ID); err != nil {
		t.Fatal(err)
	}
	raceResult := make(chan error, 1)
	go func() {
		raceResult <- c.Resolve(ctx, "alice", m.ID, sdk.Review{Operation: competing, Finding: "observed", Evidence: "late-result"})
	}()
	if _, err = db.Pool().Exec("UPDATE operations SET state='success' WHERE id=$1", competing); err != nil {
		t.Fatal(err)
	}
	if e := <-raceResult; e != nil && !errors.Is(e, sdk.ErrConflict) {
		t.Fatal(e)
	}
	if final, e := c.Operation(ctx, "agent", competing); e != nil || final.State != "success" {
		t.Fatal(final, e)
	}
	if _, err = client.Revoke(ctx, "alice", g.ID); err != nil {
		t.Fatal(err)
	}
	denied("agent", input)
	var pilotCalls int32
	if dir := os.Getenv("AHA_SERVER"); dir != "" {
		trial := grant(true)
		key := id()
		pilotDB := database(t)
		cfg := aha.Config{
			Binding: aha.Binding{Owner: "u-00000001", Agent: "a-abc00123", Repository: "123", Credential: m.ID, Grant: trial.ID},
			Key:     key, Tokens: func() (string, string, error) { return "alice", "agent", nil }, Ward: client, Coffer: c}
		pilot, err := aha.New(pilotDB, cfg)
		if err != nil {
			t.Fatal(err)
		}
		initialPilot := pilot
		var lostResponse atomic.Bool
		bridge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/approve" && lostResponse.CompareAndSwap(false, true) {
				rec := httptest.NewRecorder()
				initialPilot.ServeHTTP(rec, r)
				if rec.Code != 200 {
					t.Errorf("approval %d", rec.Code)
				}
				w.WriteHeader(502)
				return
			}
			initialPilot.ServeHTTP(w, r)
		}))
		defer bridge.Close()
		cmd := osexec.CommandContext(ctx, "bun", "test", "server/coffer-pilot.test.ts")
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "TEST_PILOT=" + bridge.URL, "TEST_PILOT_KEY=" + key}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		pilotCalls = 1
		if count.Load() != 2 {
			t.Fatal("pilot call count")
		}
		call := func(path, request, ticket string, status int) string {
			t.Helper()
			body, _ := json.Marshal(map[string]string{"owner": "u-00000001", "agent": "a-abc00123", "repository": "123", "request": request, "ticket": ticket})
			r := httptest.NewRequest("POST", path, bytes.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+key)
			w := httptest.NewRecorder()
			pilot.ServeHTTP(w, r)
			if w.Code != status {
				t.Fatal(path, w.Code)
			}
			if status == 200 && path != "/propose" {
				var o sdk.Operation
				if json.Unmarshal(w.Body.Bytes(), &o) != nil || o.ID == "" || o.State != "success" || len(o.Issues) != 1 {
					t.Fatal("recovery", o)
				}
				return o.ID
			}
			var res struct{ Ticket string }
			if status == 200 {
				if json.Unmarshal(w.Body.Bytes(), &res) != nil || res.Ticket == "" {
					t.Fatal("ticket")
				}
			}
			return res.Ticket
		}
		// Simulate process failure after Coffer commits and before Tide can finish.
		interrupted := call("/propose", "interrupted", "", 200)
		call("/recover", "interrupted", interrupted, 409)
		if _, err = pilotDB.Pool().Exec(`ALTER TABLE aha_approval ADD CONSTRAINT inject_failure CHECK (state <> 'finished') NOT VALID`); err != nil {
			t.Fatal(err)
		}
		call("/approve", "interrupted", interrupted, 503)
		if _, err = pilotDB.Pool().Exec("ALTER TABLE aha_approval DROP CONSTRAINT inject_failure"); err != nil {
			t.Fatal(err)
		}
		pilot, err = aha.New(pilotDB, cfg)
		if err != nil {
			t.Fatal(err)
		}
		recovered := call("/recover", "interrupted", interrupted, 200)
		if again := call("/approve", "interrupted", interrupted, 200); again != recovered {
			t.Fatal("changed result")
		}
		pilotCalls++
		pending := call("/propose", "restart", "", 200)
		call("/approve", "different", pending, 409)
		if _, err := client.Revoke(ctx, "alice", trial.ID); err != nil {
			t.Fatal(err)
		}
		call("/approve", "restart", pending, 403)
		call("/recover", "interrupted", interrupted, 403)
		call("/propose", "later", "", 403)
		if count.Load() != 1+pilotCalls {
			t.Fatal("revoked pilot reached GitHub")
		}
	}
	g = grant(true)
	input.Grant = g.ID
	if _, err = c.Invoke(ctx, "agent", m.ID, "dual", input); !errors.Is(err, sdk.ErrApproval) {
		t.Fatal(err)
	}
	ticket, err := c.Approve(ctx, "alice", m.ID, "dual", input)
	if err != nil {
		t.Fatal(err)
	}
	input.Approval = ticket.ID
	results := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := c.Invoke(ctx, "agent", m.ID, "dual", input)
			results <- err
		}()
	}
	for range 2 {
		if err = <-results; err != nil {
			t.Fatal(err)
		}
	}
	if count.Load() != 2+pilotCalls {
		t.Fatal(count.Load())
	}
	ticket, err = c.Approve(ctx, "alice", m.ID, "blocked", input)
	if err != nil {
		t.Fatal(err)
	}
	input.Approval = ticket.ID
	if _, err = client.Revoke(ctx, "alice", g.ID); err != nil {
		t.Fatal(err)
	}
	denied("agent", input)
	input = sdk.Invocation{Grant: grant(false).ID, Repository: "123"}
	if _, err = c.Invoke(ctx, "agent", m.ID, "req", input); !errors.Is(err, sdk.ErrConflict) {
		t.Fatal(err)
	}
	drop.Store(true)
	for range 2 {
		o, err := c.Invoke(ctx, "agent", m.ID, "lost", input)
		if err != nil || o.State != "unknown" {
			t.Fatal(o, err)
		}
	}
	if count.Load() != 3+pilotCalls {
		t.Fatal(count.Load())
	}
	var versions []sdk.Metadata
	for range 2 {
		candidate, err := c.Rotate(ctx, "alice", m.ID, sdk.Rotation{Secret: secret, Expected: 1})
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, candidate)
	}
	for _, candidate := range versions {
		go func() {
			_, err := c.Activate(ctx, "alice", m.ID, sdk.Activation{Expected: 1, Candidate: candidate.Candidate})
			results <- err
		}()
	}
	wins := 0
	for range 2 {
		if err = <-results; err == nil {
			wins++
		} else if !errors.Is(err, sdk.ErrConflict) {
			t.Fatal(err)
		}
	}
	if wins != 1 {
		t.Fatal(wins)
	}
	if _, err = c.Disable(ctx, "alice", m.ID); err != nil {
		t.Fatal(err)
	}
	denied("agent", input)
	audit, err := c.Audit(ctx, "alice", m.ID)
	if err != nil || len(audit.Events) == 0 {
		t.Fatal(err)
	}
	b, _ := json.Marshal(audit)
	if bytes.Contains(b, []byte(secret)) || !bytes.Contains(b, []byte(op.ID)) {
		t.Fatal("audit redaction or correlation failed")
	}
	req, _ := http.NewRequest("GET", web.URL+"/v1/credentials/"+m.ID, nil)
	req.Header.Set("Authorization", "Bearer alice")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ = io.ReadAll(res.Body)
	if bytes.Contains(b, []byte(secret)) {
		t.Fatal("credential leaked")
	}
	newKey := safe.GenerateKey()
	rotated, err := safe.ParseKeyring(newKey + " " + oldKey)
	if err != nil {
		t.Fatal(err)
	}
	rolling, err := New(ctx, db, client, rotated, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err = rolling.Rekey(cancelled); err == nil {
		t.Fatal("did not interrupt rotation")
	}
	if n, err := rolling.Rekey(ctx); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	only, err := safe.ParseKeyring(newKey)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := New(ctx, db, client, only, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if n, err := fresh.Rekey(ctx); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	if _, err = db.Pool().ExecContext(ctx, "UPDATE credential_versions SET ciphertext=(SELECT ciphertext FROM credential_versions WHERE version=1) WHERE version=2"); err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.Rekey(ctx); !errors.Is(err, safe.ErrOpen) {
		t.Fatal("version swap was not detected", err)
	}
	ward.Close()
	if _, err = c.Invoke(ctx, "agent", m.ID, "offline", input); !errors.Is(err, sdk.ErrUnavailable) {
		t.Fatal(err)
	}
	page, err := s.audit.Query(ctx, wake.Query{Stream: tenant(a), ResourceID: m.ID})
	if err != nil || len(page.Events) == 0 {
		t.Fatal(err)
	}
	found := false
	for _, event := range page.Events {
		if event.Reason == "ward_unavailable" && event.RequestID == "offline" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing outage audit")
	}
	if count.Load() != 3+pilotCalls {
		t.Fatal(count.Load())
	}
}
