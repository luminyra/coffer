//go:build integration

package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/cask/casktest"
	"github.com/luminyra/coffer"
	cofferevent "github.com/luminyra/coffer/event"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/dove"
	dovenats "github.com/luminyra/dove/nats"
	"github.com/luminyra/hail"
	"github.com/luminyra/obs/telemetry"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/ward/event"
	"github.com/luminyra/ward/sdk/go/leavers"
	"github.com/nats-io/nats-server/v2/server"
	natsgo "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

func body(t *testing.T, typ event.Type, app, id string) []byte {
	t.Helper()
	var data any = event.UserData{AppID: app, UserID: id, User: event.User{UserID: id}}
	if event.IsMachine(id) {
		data = event.MachineData{AppID: app, UserID: id, Machine: event.Machine{MachineID: id}}
	}
	b, err := json.Marshal(event.Message[any]{Type: typ, Timestamp: time.Now().UTC(), Data: data})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// received is what an app was told, by one of the two ways.
type received struct {
	mu  sync.Mutex
	all []string
}

func (r *received) events() coffersdk.Events {
	note := func(_ context.Context, m cofferevent.Message[cofferevent.ApprovalData]) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if e := string(m.Type) + " " + m.ID + " " + m.Data.InvocationID; !slices.Contains(r.all, e) {
			r.all = append(r.all, e)
		}
		return nil
	}
	return coffersdk.Events{ApprovalRequested: note, ApprovalApproved: note, ApprovalDenied: note, ApprovalExpired: note}
}

func (r *received) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.all)
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not in time: " + what)
		}
	}
}

// TestEventsBothWays runs coffer, has Ward tell it of deletions over NATS,
// whose stream comes later than coffer, and by webhook, and receives what
// coffer tells of approvals in both ways with the SDK.
func TestEventsBothWays(t *testing.T) {
	broker, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go broker.Start()
	t.Cleanup(func() { broker.Shutdown(); broker.WaitForShutdown() })
	if !broker.ReadyForConnections(10 * time.Second) {
		t.Fatal("NATS did not start")
	}
	secret, err := hail.ParseSecret(whsecTest)
	if err != nil {
		t.Fatal(err)
	}
	var byHook, byNATS received
	hook, err := coffersdk.Webhook{Events: byHook.events(), Secrets: []string{whsecTest}}.Handler()
	if err != nil {
		t.Fatal(err)
	}
	// The app's endpoint is away at first.
	var asked sync.Once
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		away := false
		asked.Do(func() { away = true })
		if away {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		hook.ServeHTTP(w, r)
	}))
	t.Cleanup(web.Close)

	key, url := safe.GenerateKey(), casktest.URL(t, "COFFER_TEST_DATABASE_URL")
	file := t.TempDir() + "/coffer.toml"
	write(t, file, `
[webhooks]
interval = "50ms"
allow_private_networks = true

[[apps]]
id = "app"
webhook = { enabled = true, url = "`+web.URL+`/hooks/coffer", secrets = ["`+whsecTest+`"] }
`)
	ctx, stop := context.WithCancel(t.Context())
	bound, ended := make(chan map[string]net.Addr, 1), make(chan error, 1)
	go func() {
		ended <- Run(ctx, []string{"-config", file}, Options{Log: io.Discard, Started: func(a map[string]net.Addr) { bound <- a }, Lookup: env(map[string]string{
			"COFFER_DATABASE_URL": url, "COFFER_WARD_ORIGIN": "http://127.0.0.1:1", "COFFER_KEYS": "1:" + key, "COFFER_DIGEST_KEY": key,
			"COFFER_ADDR": "127.0.0.1:0", "COFFER_INTERNAL_ADDR": "127.0.0.1:0",
			"COFFER_EVENTS_ENABLED": "true", "COFFER_EVENTS_NATS_URL": broker.ClientURL(), "COFFER_EVENTS_INTERVAL": "50ms",
			"COFFER_WARD_EVENTS_ENABLED": "true", "COFFER_WARD_EVENTS_NATS_URL": broker.ClientURL(), "COFFER_WARD_WEBHOOK_SECRETS": whsecTest,
		})})
	}()
	var internal string
	select {
	case a := <-bound:
		internal = "http://" + a["internal"].String()
	case err := <-ended:
		t.Fatal(err)
	}
	defer func() {
		stop()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	db, err := cask.Open("pgx", cask.PoolConfig{URL: url}, cask.Config{Dialect: cask.Postgres})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	nc, err := natsgo.Connect(broker.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}

	// An invocation whose time to be decided about ran out: the job of the
	// running coffer tells of it at once when it starts, or a minute later, so
	// another server on the same database takes its part here.
	seedExpired(t, db)
	keys, err := safe.ParseKeyring(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Load([]string{"-config", file}, env(map[string]string{"COFFER_DATABASE_URL": url, "COFFER_WARD_ORIGIN": "http://127.0.0.1:1", "COFFER_KEYS": "1:" + key, "COFFER_DIGEST_KEY": key, "COFFER_EVENTS_ENABLED": "true"}), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ins, err := telemetry.Setup(t.Context(), cfg.Telemetry)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ins.Shutdown(context.Background()) })
	out, err := newOutbound(cfg, db, ins, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s, err := coffer.New(t.Context(), coffer.Options{DB: db, Identity: nobody{}, Keys: keys, DigestKey: []byte(strings.Repeat("k", 32)), Events: out.options})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LapseApprovals(t.Context()); err != nil {
		t.Fatal(err)
	}
	until(t, "the stream of coffer's events", func() bool { _, err := js.Stream(t.Context(), "COFFER_EVENTS"); return err == nil })
	src, err := dovenats.NewSubscription(dovenats.Config{JS: js, Stream: "COFFER_EVENTS"}, dovenats.Subscription{Topic: coffersdk.Subjects("", "app"), Group: "app"})
	if err != nil {
		t.Fatal(err)
	}
	consumer := coffersdk.NewConsumer(src, byNATS.events(), dove.ConsumerConfig{})
	if err := consumer.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = consumer.Shutdown(context.Background()) })
	until(t, "the event by NATS and by webhook", func() bool { return len(byNATS.list()) == 1 && len(byHook.list()) == 1 })
	if a, b := byNATS.list(), byHook.list(); !slices.Equal(a, b) || !strings.HasPrefix(a[0], "approval.expired ") {
		t.Errorf("%q by NATS, %q by webhook", a, b)
	}

	pub := dovenats.NewStreamPublisher(js, jetstream.StreamConfig{Name: "WARD_EVENTS", Subjects: []string{"ward.events.>"}, Duplicates: time.Minute})
	publish := func(id string, typ event.Type, app, who string) {
		t.Helper()
		if err := pub.Publish(t.Context(), dove.Message{ID: id, Topic: event.Subject("", app, typ), Key: who, Payload: body(t, typ, app, who)}); err != nil {
			t.Fatal(err)
		}
	}
	post := func(id string, b []byte, s hail.Secret, want int) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, internal+"/hooks/ward", strings.NewReader(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		hail.SetHeaders(r.Header, id, time.Now(), b, s)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("webhook %s: %d, want %d", id, resp.StatusCode, want)
		}
	}
	publish("e1", event.UserUpdated, "app", "user_updated")
	publish("e2", event.UserDeleted, "app", "user_1")
	publish("e3", event.MachineDeleted, "app", "machine_1")
	gone := body(t, event.UserDeleted, "app", "user_2")
	other, err := hail.ParseSecret("whsec_" + base64.StdEncoding.EncodeToString([]byte("another secret of 24 b..")))
	if err != nil {
		t.Fatal(err)
	}
	post("e4", gone, other, http.StatusUnauthorized)
	post("e4", gone, secret, http.StatusNoContent)
	post("e4", gone, secret, http.StatusNoContent)
	publish("e4", event.UserDeleted, "app", "user_2")
	post("e5", body(t, event.MachineUpdated, "app", "machine_2"), secret, http.StatusNoContent)
	post("e6", body(t, event.MachineDeleted, "app", "machine_3"), secret, http.StatusNoContent)

	want := "machine_1 machine_3 user_1 user_2"
	until(t, "deleted "+want, func() bool {
		got, err := db.Get[string](t.Context(), "SELECT coalesce(string_agg(id, ' ' ORDER BY id), '') FROM deleted_principals WHERE app_id = 'app'")
		if err != nil {
			t.Fatal(err)
		}
		return got == want
	})
}

// seedExpired puts an invocation of the app that waited for too long into
// db, as a call and a day would.
func seedExpired(t *testing.T, db *cask.DB) {
	t.Helper()
	for _, q := range []string{
		`WITH c AS (INSERT INTO credentials (id, tenant, name, provider, kind, creator, registration_id, fingerprint)
  VALUES ('0198c0de-0000-7000-8000-000000000001', 'app/org/org', 'main', 'github', 'token', 'alice', 'k', '') RETURNING id)
  INSERT INTO credential_versions (credential, version, ciphertext) SELECT id, 1, 'sealed' FROM c`,
		`INSERT INTO invocations (id, tenant, actor, actor_name, request_id, action, action_version, effect, credential, version, grantor, params, digest, state)
  VALUES ('0198c0de-0000-7000-8000-000000000002', 'app/org/org', 'machine_9', 'robot', 'k', 'github.issues.comment', 1, 'write', '0198c0de-0000-7000-8000-000000000001', 1, 'alice', '{}', repeat('0', 64), 'waiting')`,
		`INSERT INTO approvals (invocation, requested_at, expires_at) VALUES ('0198c0de-0000-7000-8000-000000000002', now() - interval '1 day', now() - interval '1 second')`,
	} {
		if _, err := db.Exec(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
}

// The principals of TestDeletePrincipals, with IDs as Ward makes them.
const (
	stays  = "0198c0de-0000-7000-8000-00000000000a"
	leaver = "machine_0198c0de-0000-7000-8000-00000000000b"
	unsure = "machine_0198c0de-0000-7000-8000-00000000000c"
	appKey = "rk_app"
	// newcomer was made after the others.
	newcomer = "0198c0df-0000-7000-8000-00000000000d"
)

// fakeWard answers as Ward does to who has the app's key: that it has those
// in there alone, and nothing else about unsure.
func fakeWard(t *testing.T, there ...string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/access/key", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+appKey {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"appId":"app","readOnly":true}`)
	})
	mux.HandleFunc("GET /v1/{kind}/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, reason := r.PathValue("id"), "USER_NOT_FOUND"
		if event.IsMachine(id) {
			reason = "MACHINE_NOT_FOUND"
		}
		switch {
		case r.Header.Get("Authorization") != "Bearer "+appKey || id == unsure:
			w.WriteHeader(http.StatusForbidden)
		case slices.Contains(there, id):
			_, _ = io.WriteString(w, `{}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"status":404,"code":"NOT_FOUND","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"`+reason+`","domain":"ward.luminyra.dev"}]}`)
		}
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

// TestDeletePrincipals removes, from the command line, what is kept for
// somebody whose deletion coffer never heard of.
func TestDeletePrincipals(t *testing.T) {
	key, url := safe.GenerateKey(), casktest.URL(t, "COFFER_TEST_DATABASE_URL")
	ward, old, empty := fakeWard(t, stays, newcomer), fakeWard(t, stays), fakeWard(t)
	file := t.TempDir() + "/coffer.toml"
	run := func(ward *httptest.Server, key2 string, args ...string) (string, error) {
		t.Helper()
		write(t, file, "[ward]\nsecret_keys = { app = \""+key2+"\", other = \""+key2+"\" }\n")
		var out strings.Builder
		o := Options{Log: io.Discard, Lookup: env(map[string]string{"COFFER_DATABASE_URL": url, "COFFER_WARD_ORIGIN": ward.URL, "COFFER_KEYS": "1:" + key, "COFFER_DIGEST_KEY": key})}
		err := DeletePrincipals(t.Context(), append(args, "-config", file), o, &out)
		return out.String(), err
	}
	// The first makes the schema, and has never seen the app.
	if _, err := run(ward, appKey, "app", "-yes"); err == nil {
		t.Error("took an app that coffer has never seen")
	}
	db, err := cask.Open("pgx", cask.PoolConfig{URL: url}, cask.Config{Dialect: cask.Postgres})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	seedExpired(t, db)
	for n, id := range []string{stays, leaver, unsure, newcomer} {
		if _, err := db.Exec(t.Context(), `INSERT INTO invocations (id, tenant, actor, actor_name, request_id, action, action_version, effect, credential, version, grantor, params, digest, state)
  VALUES (@id, 'app/org/org', @actor, 'robot', 'k', 'github.issues.comment', 1, 'write', '0198c0de-0000-7000-8000-000000000001', 1, 'alice', '{}', repeat('0', 64), 'waiting')`,
			cask.Args{"id": fmt.Sprintf("0198c0de-0000-7000-8000-0000000001%02d", n), "actor": id}); err != nil {
			t.Fatal(err)
		}
	}
	deleted := func() string {
		t.Helper()
		got, err := db.Get[string](t.Context(), "SELECT coalesce(string_agg(app_id || ' ' || id, ' ' ORDER BY id), '') FROM deleted_principals")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	if out, err := run(ward, appKey, "app"); !errors.Is(err, leavers.ErrIncomplete) || !strings.Contains(out, leaver) || !strings.Contains(out, "requests that wait: 1") {
		t.Errorf("listed %q, %v", out, err)
	}
	if _, err := run(ward, "rk_other", "app", "-yes"); err == nil {
		t.Error("took another app's key")
	}
	if _, err := run(empty, appKey, "app", "-yes"); err == nil {
		t.Error("went on though Ward has nobody")
	}
	// Restored from a backup, Ward lacks whoever signed up since.
	if out, err := run(old, appKey, "app", "-yes"); !errors.Is(err, leavers.ErrOldWard) || !strings.Contains(out, newcomer) {
		t.Errorf("a Ward with old data: %q, %v", out, err)
	}
	if out, err := run(ward, appKey, "app", stays, "machine_9", "0198c0de-0000-7000-8000-00000000000f", "-yes"); err != nil {
		t.Errorf("nobody to delete: %q, %v", out, err)
	}
	for _, args := range [][]string{{}, {"other", "-yes"}, {"another", "-yes"}} {
		if _, err := run(ward, appKey, args...); err == nil {
			t.Errorf("%q: taken", args)
		}
	}
	if got := deleted(); got != "" {
		t.Fatalf("deleted %q", got)
	}
	if out, err := run(ward, appKey, "app", "-yes"); !errors.Is(err, leavers.ErrIncomplete) || !strings.Contains(out, "with 1 entries in the audit") {
		t.Errorf("deleted %q, %v; want that one is unclear", out, err)
	}
	if got := deleted(); got != "app "+leaver {
		t.Fatalf("deleted %q", got)
	}
}

// TestSweep has Ward delete an app of which coffer never heard: its credentials go,
// though not while Ward refuses to say, and none of an app that Ward has.
func TestSweep(t *testing.T) {
	const lost, kept = "0198c0de-0000-7000-8000-000000000001", "0198c0de-0000-7000-8000-000000000002"
	var refuses atomic.Bool
	refuses.Store(true)
	ward := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuses.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		apps := []string{}
		for _, id := range r.URL.Query()["app_id"] {
			if id != lost {
				apps = append(apps, `{"app_id":"`+id+`","name":"Kept"}`)
			}
		}
		_, _ = io.WriteString(w, `{"apps":[`+strings.Join(apps, ",")+`]}`)
	}))
	t.Cleanup(ward.Close)
	key, url := safe.GenerateKey(), casktest.URL(t, "COFFER_TEST_DATABASE_URL")
	ctx, stop := context.WithCancel(t.Context())
	bound, ended := make(chan map[string]net.Addr, 1), make(chan error, 1)
	go func() {
		ended <- Run(ctx, nil, Options{Log: io.Discard, AppSweep: 10 * time.Millisecond, Started: func(a map[string]net.Addr) { bound <- a }, Lookup: env(map[string]string{
			"COFFER_DATABASE_URL": url, "COFFER_WARD_ORIGIN": ward.URL, "COFFER_KEYS": "1:" + key, "COFFER_DIGEST_KEY": key,
			"COFFER_ADDR": "127.0.0.1:0", "COFFER_INTERNAL_ADDR": "127.0.0.1:0",
		})})
	}()
	select {
	case <-bound:
	case err := <-ended:
		t.Fatal(err)
	}
	defer func() {
		stop()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	db, err := cask.Open("pgx", cask.PoolConfig{URL: url}, cask.Config{Dialect: cask.Postgres})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for n, app := range []string{lost, kept} {
		if _, err := db.Exec(t.Context(), `WITH c AS (INSERT INTO credentials (id, tenant, name, provider, kind, creator, registration_id, fingerprint)
  VALUES (@id, @tenant, 'main', 'github', 'token', 'alice', 'k', '') RETURNING id)
  INSERT INTO credential_versions (credential, version, ciphertext) SELECT id, 1, 'sealed' FROM c`,
			cask.Args{"id": fmt.Sprintf("0198c0de-0000-7000-8000-00000000010%d", n), "tenant": app + "/org/org"}); err != nil {
			t.Fatal(err)
		}
	}
	usable := func() string {
		t.Helper()
		got, err := db.Get[string](t.Context(), `SELECT coalesce(string_agg(split_part(tenant, '/', 1), ' ' ORDER BY tenant), '') FROM credentials c
  JOIN credential_versions v ON v.credential = c.id WHERE c.disabled_at IS NULL AND v.ciphertext IS NOT NULL`)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	time.Sleep(time.Second) // a hundred checks
	if got := usable(); got != lost+" "+kept {
		t.Fatalf("while Ward refuses: %q", got)
	}
	refuses.Store(false)
	until(t, "the deleted app's credential to go", func() bool { return usable() == kept })
	// It is done with, and not deleted over and over.
	deletedAt := func() time.Time {
		t.Helper()
		at, err := db.Get[time.Time](t.Context(), "SELECT deleted_at FROM deleted_principals WHERE app_id = @app AND id = ''", cask.Args{"app": lost})
		if err != nil {
			t.Fatal(err)
		}
		return at
	}
	at := deletedAt()
	time.Sleep(time.Second)
	if again := deletedAt(); !again.Equal(at) {
		t.Errorf("deleted at %v, and again at %v", at, again)
	}
}

// A webhook that arrives while coffer migrates is refused, for Ward to send
// again.
func TestDeletionBeforeTheServer(t *testing.T) {
	if err := deletions(new(deleter), nil, slog.Default()).Handle(t.Context(), "e1", body(t, event.UserDeleted, "app", "user_1")); err == nil {
		t.Fatal("taken before there is a server")
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}
