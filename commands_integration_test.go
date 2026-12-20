//go:build integration

package coffer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"uuid"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/obs/telemetry"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
	"github.com/luminyra/writ"
	"github.com/luminyra/writ/otelwrit"
)

// TestCredentialCommands runs the credential commands without Ward: the
// rules, concurrent changes, version conflicts and the audit written in
// each change's transaction.
func TestCredentialCommands(t *testing.T) {
	ctx := t.Context()
	db := database(t)
	ward, err := authz.NewClientWith("https://ward.invalid", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := safe.ParseKeyring(safe.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var calls []string
	trace := writ.Middleware(func(ctx context.Context, call writ.Call, next func(context.Context) error) error {
		mu.Lock()
		calls = append(calls, call.Operation)
		mu.Unlock()
		return next(ctx)
	})
	s, err := New(ctx, db, ward, keys, bytes.Repeat([]byte{3}, 32), trace)
	if err != nil {
		t.Fatal(err)
	}
	alice := authz.Actor{User: "alice", App: "app", Org: "org"}
	const secret = "test-only-secret"
	if _, err := s.cmd.register.Handle(ctx, registerCredential{Actor: alice, Key: "reg", Secret: " leading"}); !errors.Is(err, coffersdk.ErrInvalid) {
		t.Fatal(err)
	}
	m, err := s.cmd.register.Handle(ctx, registerCredential{Actor: alice, Key: "reg", Secret: secret})
	if err != nil || m.Version != 1 || !m.Active {
		t.Fatal(m, err)
	}
	if again, err := s.cmd.register.Handle(ctx, registerCredential{Actor: alice, Key: "reg", Secret: secret}); err != nil || again != m {
		t.Fatal(again, err)
	}
	if _, err := s.cmd.rotate.Handle(ctx, rotateCredential{Actor: authz.Actor{User: "alice", App: "app", Org: "other"}, ID: m.ID,
		Rotation: coffersdk.Rotation{Expected: 1, Secret: secret}}); statusOf(err) != http.StatusForbidden {
		t.Fatal("rotated another tenant's credential", err)
	}

	// Concurrent rotations lock the credential in turn, so both apply.
	results := make(chan coffersdk.Metadata, 2)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			c, err := s.cmd.rotate.Handle(ctx, rotateCredential{Actor: alice, ID: m.ID, Rotation: coffersdk.Rotation{Expected: 1, Secret: secret}})
			results <- c
			errs <- err
		}()
	}
	var candidates []int64
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
		candidates = append(candidates, (<-results).Candidate)
	}
	slices.Sort(candidates)
	if !slices.Equal(candidates, []int64{2, 3}) {
		t.Fatal(candidates)
	}

	// A credential saved at a revision that is no longer current conflicts.
	var stale *domain.Credential
	if err := db.Tx(ctx, func(ctx context.Context) error {
		stale, err = s.credentials.load(ctx, m.ID, tenant(alice))
		return err
	}); err != nil || stale.Version() != 3 || stale.Latest != 3 {
		t.Fatal(stale, err)
	}
	if active, err := s.cmd.activate.Handle(ctx, activateCredential{Actor: alice, ID: m.ID, Activation: coffersdk.Activation{Expected: 1, Candidate: 3}}); err != nil || active.Version != 3 {
		t.Fatal(active, err)
	}
	if _, err := s.cmd.activate.Handle(ctx, activateCredential{Actor: alice, ID: m.ID, Activation: coffersdk.Activation{Expected: 1, Candidate: 2}}); !errors.Is(err, domain.ErrStale) {
		t.Fatal(err)
	}
	err = db.Tx(ctx, func(ctx context.Context) error {
		stale.Disable("alice")
		return s.credentials.save(ctx, stale)
	})
	if !errors.Is(err, writ.ErrConflict) || statusOf(err) != http.StatusConflict {
		t.Fatal(err)
	}

	// An audit event that cannot be written rolls its change back.
	if _, err := db.Pool().ExecContext(ctx, "ALTER TABLE wake_events RENAME TO wake_events_away"); err != nil {
		t.Fatal(err)
	}
	_, err = s.cmd.disable.Handle(ctx, disableCredential{Actor: alice, ID: m.ID})
	if _, renameErr := db.Pool().ExecContext(ctx, "ALTER TABLE wake_events_away RENAME TO wake_events"); renameErr != nil {
		t.Fatal(renameErr)
	}
	if err == nil {
		t.Fatal("disabled without an audit")
	}
	var disabled bool
	if err := db.Pool().QueryRowContext(ctx, "SELECT disabled_at IS NOT NULL FROM credentials WHERE id=$1", m.ID).Scan(&disabled); err != nil || disabled {
		t.Fatal("the change outlived its audit", err)
	}

	for range 2 {
		if off, err := s.cmd.disable.Handle(ctx, disableCredential{Actor: alice, ID: m.ID}); err != nil || off.Active || off.Version != 3 {
			t.Fatal(off, err)
		}
	}
	if _, err := s.cmd.rotate.Handle(ctx, rotateCredential{Actor: alice, ID: m.ID, Rotation: coffersdk.Rotation{Expected: 3, Secret: secret}}); !errors.Is(err, domain.ErrDisabled) || statusOf(err) != http.StatusForbidden {
		t.Fatal(err)
	}

	// One audit event per change that committed, none for refusals or for
	// disabling a disabled credential.
	page, err := s.audit.Query(ctx, wake.Query{Stream: tenant(alice), ResourceID: m.ID})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range slices.Backward(page.Events) {
		if e.Actor != wake.UserActor("alice") || e.Outcome != wake.Success || e.RequestID == "" {
			t.Fatal(e)
		}
		actions = append(actions, e.Action)
	}
	if want := []string{"credential.register", "credential.versions", "credential.versions", "credential.activate", "credential.disable"}; !slices.Equal(actions, want) {
		t.Fatal(actions)
	}
	if first := page.Events[len(page.Events)-1]; first.RequestID != "reg" || fmt.Sprint(first.Attrs["version"]) != "1" {
		t.Fatal(first)
	}
	if !slices.Contains(calls, "credentials.Register") || !slices.Contains(calls, "credentials.Disable") {
		t.Fatal(calls)
	}

	var row struct {
		revision   int64
		ciphertext string
	}
	if err := db.Pool().QueryRowContext(ctx, "SELECT revision FROM credentials WHERE id=$1", m.ID).Scan(&row.revision); err != nil || row.revision != 5 {
		t.Fatal(row.revision, err)
	}
	if err := db.Pool().QueryRowContext(ctx, "SELECT ciphertext FROM credential_versions WHERE credential=$1 AND version=3", m.ID).Scan(&row.ciphertext); err != nil || bytes.Contains([]byte(row.ciphertext), []byte(secret)) {
		t.Fatal("the secret is stored in the clear", err)
	}
}

// TestClaimResult checks that a refused claim returns the invocation as it
// left it through the whole chain, otelwrit, Log, Validate and CommitTo,
// so that the refusal is audited with its operation.
func TestClaimResult(t *testing.T) {
	ctx := t.Context()
	db := database(t)
	ward, err := authz.NewClientWith("https://ward.invalid", http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := safe.ParseKeyring(safe.GenerateKey())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(ctx, db, ward, keys, bytes.Repeat([]byte{3}, 32), otelwrit.Middleware(telemetry.New()))
	if err != nil {
		t.Fatal(err)
	}
	alice := authz.Actor{User: "alice", App: "app", Org: "org"}
	m, err := s.cmd.register.Handle(ctx, registerCredential{Actor: alice, Key: "reg", Secret: "test-only-secret"})
	if err != nil {
		t.Fatal(err)
	}
	call := invocation{
		d:     authz.Decision{ID: uuid.NewV7().String(), Effect: authz.NeedsApproval, Actor: authz.Actor{User: "agent", App: "app", Org: "org"}, Grantor: "alice"},
		owner: tenant(alice), id: m.ID, key: "req",
		input: coffersdk.Invocation{Grant: uuid.NewV7().String(), Repository: "123"},
	}
	out, err := s.cmd.claim.Handle(ctx, claimOperation{call})
	if !errors.Is(err, coffersdk.ErrApproval) || out.secret != "" || out.call.op.ID == "" || out.call.op.Version != 1 || out.call.id != m.ID {
		t.Fatal(out.call.op, err)
	}
	var n int
	if err := db.Pool().QueryRowContext(ctx, "SELECT count(*) FROM operations").Scan(&n); err != nil || n != 0 {
		t.Fatal("a refused claim was committed", n, err)
	}
	if _, err := s.cmd.disable.Handle(ctx, disableCredential{Actor: alice, ID: m.ID}); err != nil {
		t.Fatal(err)
	}
	out, err = s.cmd.claim.Handle(ctx, claimOperation{call})
	if statusOf(err) != http.StatusForbidden || out.call.op.ID != "" || out.call.key != "req" {
		t.Fatal(out.call.op, err)
	}
}
