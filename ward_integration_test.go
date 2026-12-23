//go:build integration

package coffer

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"testing"
	"time"
	"uuid"

	"github.com/luminyra/cask/casktest"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
)

// TestWithWard runs coffer against ward's own handler and schema instead of
// the fake, with test tokens in place of ward's signatures: the two agree
// about machines, roles and who may know of whom.
func TestWithWard(t *testing.T) {
	ctx := t.Context()
	iam := casktest.Open(t, "COFFER_TEST_DATABASE_URL", os.DirFS(os.Getenv("WARD_MIGRATIONS")))
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := iam.Pool().ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	id := func() string { return uuid.NewV7().String() }
	app, org, user, owner, robot, key := id(), id(), id(), id(), id(), id()
	exec("INSERT INTO pools VALUES ($1)", app)
	exec("INSERT INTO apps(id,name,created_at,pool_id) VALUES ($1,'test',now(),$1)", app)
	exec("INSERT INTO organizations VALUES ($1,$2,'demo',now())", org, app)
	exec("INSERT INTO users(id,pool_id,display_name,password_hash,status,created_at,updated_at,version) VALUES ($1,$2,'Alice','x','active',now(),now(),1)", user, app)
	exec("INSERT INTO organization_members VALUES ($1,$2,'credential_admin',now())", org, user)
	exec("INSERT INTO users(id,pool_id,display_name,password_hash,status,created_at,updated_at,version) VALUES ($1,$2,'Olga','x','active',now(),now(),1)", owner, app)
	exec("INSERT INTO organization_members VALUES ($1,$2,'member',now())", org, owner)
	exec("INSERT INTO machines(id,app_id,pool_id,organization_id,owner_id,display_name,kind,created_at,updated_at) VALUES ($1,$2,$2,$3,$4,'Robot','agent',now(),now())", robot, app, org, owner)
	exec("INSERT INTO machine_keys(id,machine_id,public_key,name,created_at) VALUES ($1,$2,'x','test',now())", key, robot)
	machine := "machine_" + robot
	ward := httptest.NewServer(authz.NewHandler(iam.Pool(), func(_ context.Context, token string) (authz.Actor, error) {
		switch token {
		case "alice":
			return authz.Actor{User: user, App: app, Org: org, Session: id(), Kind: authz.KindUser}, nil
		case "robot":
			return authz.Actor{User: machine, App: app, Org: org, Kind: authz.KindMachine, Key: key}, nil
		}
		return authz.Actor{}, authz.ErrDenied
	}, nil, nil))
	defer ward.Close()
	client, err := authz.NewClient(ward.URL)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t, func(o *Options) { o.Identity = client })
	c := w.register("alice", "main")
	g := w.grant("alice", machine, c, "github.issues.comment")
	if g.SubjectName != "Robot" {
		t.Errorf("%+v", g)
	}
	i := must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	if _, err := w.c.Approve(ctx, "robot", i.ID, i.Approval.Digest); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	must(w.c.Approve(ctx, "alice", i.ID, i.Approval.Digest))(t)
	if out := must(w.c.Invoke(ctx, "robot", "k", comment))(t); out.State != "success" || len(w.github.sent()) != 1 {
		t.Errorf("%+v", out)
	}
	if _, err := w.c.Grant(ctx, "alice", w.key(), coffersdk.GrantRequest{Subject: "machine_" + id(), Credential: c.ID, Action: list.Action,
		Constraints: map[string][]string{"repository": {"123"}}, ExpiresAt: time.Now().Add(time.Hour)}); !errors.Is(err, coffersdk.ErrInvalid) {
		t.Error(err)
	}
	// The grantor loses the role, gets it back, then the key is deleted.
	exec("UPDATE organization_members SET roles = 'member' WHERE user_id = $1", user)
	if _, err := w.c.Invoke(ctx, "robot", "k", comment); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	exec("UPDATE organization_members SET roles = 'credential_admin' WHERE user_id = $1", user)
	must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	// The machine's owner leaves the organization with their account and the
	// machine still active, and comes back.
	exec("DELETE FROM organization_members WHERE user_id = $1", owner)
	if _, err := w.c.Invoke(ctx, "robot", "k", comment); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	exec("INSERT INTO organization_members VALUES ($1,$2,'member',now())", org, owner)
	must(w.c.Invoke(ctx, "robot", "k", comment))(t)
	exec("DELETE FROM machine_keys WHERE id = $1", key)
	if _, err := w.c.Invoke(ctx, "robot", "k", comment); !errors.Is(err, coffersdk.ErrDenied) {
		t.Error(err)
	}
	if sent := w.github.sent(); len(sent) != 0 {
		t.Error(sent)
	}
}
