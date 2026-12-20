package domain_test

import (
	"errors"
	"testing"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/writ"
	"github.com/luminyra/writ/writtest"
)

func TestCredentialRules(t *testing.T) {
	c := domain.Register("c-1", "app/org/o", "alice", "reg", []byte{1})
	if c.Current != 1 || c.Latest != 1 || c.Disabled {
		t.Fatal(c)
	}
	if _, err := c.Stage("alice", 2); !errors.Is(err, domain.ErrStale) || !errors.Is(err, coffersdk.ErrConflict) {
		t.Fatal(err)
	}
	for want := int64(2); want <= 3; want++ {
		if got, err := c.Stage("alice", 1); err != nil || got != want {
			t.Fatal(got, err)
		}
	}
	for _, bad := range []struct{ expected, candidate int64 }{{2, 3}, {1, 1}, {1, 4}} {
		if err := c.Activate("alice", bad.expected, bad.candidate); !errors.Is(err, coffersdk.ErrConflict) {
			t.Fatal(bad, err)
		}
	}
	if err := c.Activate("alice", 1, 3); err != nil || c.Current != 3 {
		t.Fatal(c.Current, err)
	}
	if !c.Disable("bob") || c.Disable("bob") {
		t.Fatal("disable is not idempotent")
	}
	if _, err := c.Stage("alice", 3); !errors.Is(err, domain.ErrDisabled) || !errors.Is(err, coffersdk.ErrDenied) {
		t.Fatal(err)
	}
	if err := c.Activate("alice", 3, 2); !errors.Is(err, domain.ErrDisabled) {
		t.Fatal(err)
	}
	writtest.AssertNames(t, c.PullEvents(), "credential.register", "credential.versions", "credential.versions",
		"credential.activate", "credential.disable")
}

func TestCredentialEvents(t *testing.T) {
	c := domain.Register("c-1", "app/org/o", "alice", "reg", []byte{1})
	if _, err := c.Stage("bob", 1); err != nil {
		t.Fatal(err)
	}
	events := c.PullEvents()
	staged, ok := writtest.Find[*domain.Staged](events)
	if !ok || staged.Tenant != "app/org/o" || staged.By != "bob" || staged.Current != 1 || staged.Candidate != 2 ||
		staged.AggregateID() != "c-1" || staged.AggregateVersion() != 1 {
		t.Fatal(staged)
	}
	registered, ok := writtest.Find[*domain.Registered](events)
	if !ok || registered.Request != "reg" || registered.By != "alice" || registered.Current != 1 {
		t.Fatal(registered)
	}
}

func TestCredentialVersionConflict(t *testing.T) {
	ctx := t.Context()
	repo := writtest.NewRepo[domain.Credential]("credential")
	if err := repo.Save(ctx, domain.Register("c-1", "t", "alice", "reg", nil)); err != nil {
		t.Fatal(err)
	}
	first, err := repo.Load(ctx, "c-1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := repo.Load(ctx, "c-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.Stage("alice", 1); err != nil {
		t.Fatal(err)
	}
	if err := repo.Save(ctx, first); err != nil || first.Version() != 2 {
		t.Fatal(first.Version(), err)
	}
	second.Disable("bob")
	if err := repo.Save(ctx, second); !errors.Is(err, writ.ErrConflict) {
		t.Fatal(err)
	}
	stored, _ := repo.Load(ctx, "c-1")
	if stored.Disabled || stored.Latest != 2 {
		t.Fatal(stored)
	}
}
