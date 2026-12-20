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
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/luminyra/cask"
	coffersdk "github.com/luminyra/coffer/sdk"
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
	var drop, hold atomic.Bool
	held, release := make(chan struct{}), make(chan struct{})
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if hold.CompareAndSwap(true, false) {
			close(held)
			<-release
		}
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
	c, err := coffersdk.New(web.URL)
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
	if _, err := c.Register(ctx, "alice", "reg", "other"); !errors.Is(err, coffersdk.ErrConflict) {
		t.Fatal(err)
	}
	if _, err := c.Describe(ctx, "agent", m.ID); !errors.Is(err, coffersdk.ErrDenied) {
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
	if _, err := c.Invoke(ctx, "agent", m.ID, "expired", coffersdk.Invocation{Grant: expired.ID, Repository: "123"}); !errors.Is(err, coffersdk.ErrDenied) {
		t.Fatal(err)
	}
	g := grant(false)
	input := coffersdk.Invocation{Grant: g.ID, Repository: "123"}
	denied := func(token string, in coffersdk.Invocation) {
		t.Helper()
		if _, err := c.Invoke(ctx, token, m.ID, "blocked", in); !errors.Is(err, coffersdk.ErrDenied) {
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
	review := coffersdk.Review{Operation: op.ID, Finding: "observed", Evidence: "case-1"}
	if err = c.Resolve(ctx, "agent", m.ID, review); !errors.Is(err, coffersdk.ErrDenied) {
		t.Fatal(err)
	}
	if err = c.Resolve(ctx, "alice", m.ID, review); err != nil {
		t.Fatal(err)
	}
	if err = c.Resolve(ctx, "alice", m.ID, review); !errors.Is(err, coffersdk.ErrConflict) {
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
		raceResult <- c.Resolve(ctx, "alice", m.ID, coffersdk.Review{Operation: competing, Finding: "observed", Evidence: "late-result"})
	}()
	if _, err = db.Pool().Exec("UPDATE operations SET state='success' WHERE id=$1", competing); err != nil {
		t.Fatal(err)
	}
	if e := <-raceResult; e != nil && !errors.Is(e, coffersdk.ErrConflict) {
		t.Fatal(e)
	}
	if final, e := c.Operation(ctx, "agent", competing); e != nil || final.State != "success" {
		t.Fatal(final, e)
	}
	if _, err = client.Revoke(ctx, "alice", g.ID); err != nil {
		t.Fatal(err)
	}
	denied("agent", input)
	g = grant(true)
	input.Grant = g.ID
	if _, err = c.Invoke(ctx, "agent", m.ID, "dual", input); !errors.Is(err, coffersdk.ErrApproval) {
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
	if count.Load() != 2 {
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
	input = coffersdk.Invocation{Grant: grant(false).ID, Repository: "123"}
	if _, err = c.Invoke(ctx, "agent", m.ID, "req", input); !errors.Is(err, coffersdk.ErrConflict) {
		t.Fatal(err)
	}
	drop.Store(true)
	for range 2 {
		o, err := c.Invoke(ctx, "agent", m.ID, "lost", input)
		if err != nil || o.State != "unknown" {
			t.Fatal(o, err)
		}
	}
	if count.Load() != 3 {
		t.Fatal(count.Load())
	}
	drop.Store(false)
	// Approving a request again returns its ticket while it is usable,
	// replaces it once it has expired or the grant has changed, and is
	// refused once the ticket has been used.
	approved := coffersdk.Invocation{Grant: grant(true).ID, Repository: "123"}
	first, err := c.Approve(ctx, "alice", m.ID, "replay", approved)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := c.Approve(ctx, "alice", m.ID, "replay", approved); err != nil || again != first {
		t.Fatal(again, err)
	}
	if _, err = db.Pool().ExecContext(ctx, "UPDATE approvals SET expires_at=now()-interval '1 second' WHERE id=$1", first.ID); err != nil {
		t.Fatal(err)
	}
	renewed, err := c.Approve(ctx, "alice", m.ID, "replay", approved)
	if err != nil || renewed == first {
		t.Fatal(renewed, err)
	}
	approved.Approval = first.ID
	if _, err = c.Invoke(ctx, "agent", m.ID, "replay", approved); !errors.Is(err, coffersdk.ErrApproval) {
		t.Fatal(err)
	}
	exec("UPDATE ward_delegations SET version=version+1 WHERE id=$1", approved.Grant)
	bumped, err := c.Approve(ctx, "alice", m.ID, "replay", approved)
	if err != nil || bumped == renewed {
		t.Fatal(bumped, err)
	}
	approved.Approval = bumped.ID
	if o, err := c.Invoke(ctx, "agent", m.ID, "replay", approved); err != nil || o.State != "success" {
		t.Fatal(o, err)
	}
	if _, err = c.Approve(ctx, "alice", m.ID, "replay", approved); !errors.Is(err, coffersdk.ErrConflict) {
		t.Fatal(err)
	}
	issued, err := s.audit.Query(ctx, wake.Query{Stream: tenant(a), ResourceID: m.ID})
	if err != nil {
		t.Fatal(err)
	}
	approvals := 0
	for _, event := range issued.Events {
		if event.Action == "credential.approve" && event.RequestID == "replay" {
			approvals++
		}
	}
	if approvals != 3 {
		t.Fatal("approval audits:", approvals)
	}
	// The upstream call of a committed claim outlives a caller that
	// disconnects: the operation still completes.
	hold.Store(true)
	gone, disconnect := context.WithCancel(ctx)
	invoked := make(chan error, 1)
	go func() {
		_, err := c.Invoke(gone, "agent", m.ID, "detached", input)
		invoked <- err
	}()
	<-held
	disconnect()
	if err = <-invoked; !errors.Is(err, coffersdk.ErrUnavailable) {
		t.Fatal(err)
	}
	close(release)
	var detached string
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if err := db.Pool().QueryRowContext(ctx, "SELECT state FROM operations WHERE request_id='detached'").Scan(&detached); err == nil && detached != "pending" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("detached invocation did not finish:", detached)
		}
	}
	if detached != "success" {
		t.Fatal(detached)
	}
	if count.Load() != 5 {
		t.Fatal(count.Load())
	}
	var versions []coffersdk.Metadata
	for range 2 {
		candidate, err := c.Rotate(ctx, "alice", m.ID, coffersdk.Rotation{Secret: secret, Expected: 1})
		if err != nil {
			t.Fatal(err)
		}
		versions = append(versions, candidate)
	}
	for _, candidate := range versions {
		go func() {
			_, err := c.Activate(ctx, "alice", m.ID, coffersdk.Activation{Expected: 1, Candidate: candidate.Candidate})
			results <- err
		}()
	}
	wins := 0
	for range 2 {
		if err = <-results; err == nil {
			wins++
		} else if !errors.Is(err, coffersdk.ErrConflict) {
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
	// The authentication scheme is case-insensitive (RFC 9110).
	req.Header.Set("Authorization", "bearer alice")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatal(res.Status)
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
	if _, err = c.Invoke(ctx, "agent", m.ID, "offline", input); !errors.Is(err, coffersdk.ErrUnavailable) {
		t.Fatal(err)
	}
	// An unauthenticated caller must not write into the tenant's stream.
	page, err := s.audit.Query(ctx, wake.Query{Stream: tenant(a), ResourceID: m.ID})
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]bool{}
	for _, event := range page.Events {
		if event.Reason == "ward_unavailable" || event.RequestID == "offline" {
			t.Fatal("outage written to the tenant's audit stream", event)
		}
		if event.Action == authz.Issues && event.RequestID == "lost" {
			steps[string(event.Outcome)+"/"+event.Reason] = true
		}
	}
	// The claim and the finish of an invocation are audited in their own
	// transactions; repeating a claimed request audits nothing.
	if len(steps) != 2 || !steps[string(wake.Pending)+"/claimed"] || !steps[string(wake.Pending)+"/unknown"] {
		t.Fatal(steps)
	}
	if count.Load() != 5 {
		t.Fatal(count.Load())
	}
}
