//go:build integration

package coffer

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"uuid"

	"github.com/luminyra/cask/casktest"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/wake"
)

// Use the original migration bytes, associated data and registration format.
func v030(t *testing.T, token string) Options {
	t.Helper()
	ctx := t.Context()
	db := casktest.Open(t, "COFFER_TEST_DATABASE_URL", os.DirFS("testdata/v0.3.0"))
	o := Options{DB: db, Keys: must(safe.ParseKeyring(safe.GenerateKey()))(t), DigestKey: bytes.Repeat([]byte{4}, 32)}
	store := must(wake.NewSQL(db, wake.SQLConfig{}))(t)
	if err := store.CreateTables(ctx); err != nil {
		t.Fatal(err)
	}
	recorder := must(wake.New(store, wake.Options{}))(t)
	const owner = "app/org/org"
	id := uuid.NewV7().String()
	mac := hmac.New(sha256.New, o.DigestKey)
	mac.Write([]byte(owner + "\x00alice\x00reg\x00" + token))
	must(db.Pool().ExecContext(ctx, `INSERT INTO credentials (id,tenant,creator,registration_id,fingerprint)
 VALUES ($1,$2,'alice','reg',$3)`, id, owner, mac.Sum(nil)))(t)
	for i, value := range []string{token, newSecret} {
		ad := must(json.Marshal([]any{"coffer/github/v1", owner, id, i + 1}))(t)
		must(db.Pool().ExecContext(ctx, `INSERT INTO credential_versions(credential,version,ciphertext)
 VALUES ($1,$2,$3)`, id, i+1, o.Keys.SealStringStrict(value, string(ad))))(t)
	}
	must(recorder.Record(ctx, wake.Event{Stream: owner, Actor: wake.UserActor("alice"), Action: "credential.register",
		Resource: wake.Resource{Type: "credential", ID: id}, Outcome: wake.Success}))(t)
	must(db.Pool().ExecContext(ctx, `INSERT INTO operations(id,tenant,actor,grant_id,decision_id,request_id,credential,version,repository,state,result,started_at)
 SELECT gen_random_uuid(),tenant,'robot',gen_random_uuid(),gen_random_uuid(),k,id,1,'123',s,body,at
 FROM credentials CROSS JOIN (VALUES ('old','success','[{"number":7}]'::jsonb,now()),
 ('lost','pending',NULL,now()),('expired','success','[]'::jsonb,now()-interval '120 days'),
 ('review','unknown','null'::jsonb,now())) v(k,s,body,at);
 INSERT INTO approvals SELECT gen_random_uuid(),grant_id,1,actor,'alice',credential,repository,request_id,now()+interval '1 day',NULL
 FROM operations WHERE request_id='old';
 INSERT INTO operation_reviews SELECT id,'alice','observed','ticket',now() FROM operations WHERE request_id='review'`))(t)
	return o
}

func TestUpgradeV030(t *testing.T) {
	ctx := t.Context()
	o := v030(t, secret)
	db := o.DB.Pool()
	check := func(query string) {
		t.Helper()
		var ok bool
		if err := db.QueryRowContext(ctx, query).Scan(&ok); err != nil || !ok {
			t.Fatalf("%s: %v (%v)", query, ok, err)
		}
	}
	old := func() {
		t.Helper()
		check(`SELECT (SELECT count(*) FROM operations)=4 AND to_regclass('invocations') IS NULL
 AND (SELECT count(*) FROM wake_events WHERE seq=0)=1 AND to_regclass('coffer_v030_audit') IS NULL`)
	}
	report := must(UpgradeV030(ctx, o, false))(t)
	want := UpgradeReport{Credentials: 1, Versions: 2, Invocations: 4, Pending: 1, Results: 1, Approvals: 1, Events: 1}
	if report != want {
		t.Fatalf("preview %+v", report)
	}
	old()
	for _, change := range []func(*Options){
		func(o *Options) { o.Keys = must(safe.ParseKeyring(safe.GenerateKey()))(t) },
		func(o *Options) { o.DigestKey = make([]byte, 32) },
	} {
		bad := o
		change(&bad)
		if _, err := UpgradeV030(ctx, bad, true); err == nil {
			t.Fatal("accepted incorrect keys")
		}
		old()
	}
	// The last statement fails. All changes, including the audit, roll back.
	must(db.ExecContext(ctx, "ALTER TABLE cask_migrations ADD CONSTRAINT frozen CHECK (checksum='"+v030Checksum+"')"))(t)
	if _, err := UpgradeV030(ctx, o, true); err == nil {
		t.Fatal("expected a late failure")
	}
	old()
	must(db.ExecContext(ctx, "ALTER TABLE cask_migrations DROP CONSTRAINT frozen"))(t)
	if got := must(UpgradeV030(ctx, o, true))(t); got != want {
		t.Fatalf("applied %+v", got)
	}
	if _, err := UpgradeV030(ctx, o, true); err == nil {
		t.Fatal("accepted repeat")
	}
	check(`SELECT NOT EXISTS(SELECT FROM grants) AND NOT EXISTS(SELECT FROM approvals)
 AND (SELECT count(*) FROM coffer_v030_approvals)=1 AND (SELECT count(*) FROM coffer_v030_decisions)=4
 AND (SELECT count(*) FROM coffer_v030_audit WHERE seq=0)=1
 AND (SELECT state='unknown' FROM invocations WHERE request_id='lost')
 AND (SELECT result IS NULL AND params IS NULL FROM invocations WHERE request_id='expired')
 AND (SELECT count(*) FROM invocation_reviews WHERE evidence_ref='ticket')=1`)
	for _, table := range []string{"coffer_v030_audit", "coffer_v030_approvals", "coffer_v030_decisions"} {
		if _, err := db.ExecContext(ctx, "DELETE FROM "+table); err == nil {
			t.Fatal("mutable archive", table)
		}
	}
	w := newWorld(t, func(cfg *Options) { cfg.DB, cfg.Keys, cfg.DigestKey = o.DB, o.Keys, o.DigestKey })
	if n := must(w.VerifyAudit(ctx))(t); n != 1 {
		t.Fatal(n)
	}
	if n := must(w.Rekey(ctx))(t); n != 0 {
		t.Fatal(n)
	}
	var operationID, sealed string
	if err := db.QueryRowContext(ctx, "SELECT id::text,result FROM invocations WHERE request_id='old'").Scan(&operationID, &sealed); err != nil {
		t.Fatal(err)
	}
	plain := must(o.Keys.OpenStringStrict(sealed, resultData("app/org/org", operationID)))(t)
	var issues []struct{ Number int }
	if err := json.Unmarshal([]byte(plain), &issues); err != nil || len(issues) != 1 || issues[0].Number != 7 {
		t.Fatal("retained result changed")
	}
	var id string
	if err := db.QueryRowContext(ctx, "SELECT id::text FROM credentials").Scan(&id); err != nil {
		t.Fatal(err)
	}
	in := coffersdk.Registration{Name: "github-" + id, Provider: "github", Kind: "token", Secret: secret}
	c := must(w.c.Register(ctx, "alice", "reg", in))(t)
	if c.ID != id || c.Version != 1 || !c.Active {
		t.Fatalf("registration changed: %+v", c)
	}
	if _, err := w.c.Invoke(ctx, "robot", "old", list); !errors.Is(err, coffersdk.ErrDenied) {
		t.Fatalf("granted access: %v", err)
	}
	w.grant("alice", "robot", c, "github.issues.list")
	w.github.sent()
	if _, err := w.c.Invoke(ctx, "robot", "old", list); !errors.Is(err, coffersdk.ErrConflict) {
		t.Fatalf("replayed legacy request: %v", err)
	}
	if got := w.github.sent(); len(got) != 0 {
		t.Fatal("legacy request reached provider")
	}
	must(w.c.Invoke(ctx, "robot", "fresh", list))(t)
	if got := w.github.sent(); len(got) != 1 {
		t.Fatalf("new request count %d", len(got))
	}
	// A second startup accepts the ledger and does not repeat the import.
	must(New(ctx, Options{DB: o.DB, Identity: w.people, Keys: o.Keys, DigestKey: o.DigestKey, Transport: w.github}))(t)
	check("SELECT count(*)=5 FROM invocations")
}

func TestUpgradeV030RefusesDrift(t *testing.T) {
	o := v030(t, "short")
	db, ctx := o.DB.Pool(), t.Context()
	for _, query := range []string{
		"UPDATE cask_migrations SET finished_at=NULL",
		"UPDATE cask_migrations SET finished_at=now(),checksum='wrong'",
		"UPDATE cask_migrations SET checksum='" + v030Checksum + "',name='wrong.sql'",
		"UPDATE cask_migrations SET name='0001_init.sql'; UPDATE credentials SET current_version=3",
	} {
		must(db.ExecContext(ctx, query))(t)
		if _, err := UpgradeV030(ctx, o, true); err == nil {
			t.Fatal("accepted", query)
		}
	}
	must(db.ExecContext(ctx, "UPDATE credentials SET current_version=1"))(t)
	if got := must(UpgradeV030(ctx, o, true))(t); got.Disabled != 1 {
		t.Fatal(got)
	}
	var disabled bool
	if err := db.QueryRowContext(ctx, "SELECT disabled_at IS NOT NULL FROM credentials").Scan(&disabled); err != nil || !disabled {
		t.Fatal("short token active", err)
	}
}
