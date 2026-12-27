//go:build integration

package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/luminyra/cask"
	"github.com/luminyra/cask/casktest"
	"github.com/luminyra/seal/safe"
)

// Only the documented placement of -yes may change the database.
func TestUpgradeV030Command(t *testing.T) {
	url := casktest.URL(t, "COFFER_TEST_DATABASE_URL")
	db, err := cask.Open("pgx", cask.PoolConfig{URL: url}, cask.Config{Dialect: cask.Postgres})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	ctx := t.Context()
	if err := db.Migrate(ctx, os.DirFS("../../testdata/v0.3.0")); err != nil {
		t.Fatal(err)
	}
	keys, digest := safe.GenerateKey(), safe.GenerateKey()
	env := map[string]string{
		"COFFER_DATABASE_URL": url, "COFFER_WARD_ORIGIN": "http://127.0.0.1:1",
		"COFFER_KEYS": "1:" + keys, "COFFER_DIGEST_KEY": digest,
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	for _, tc := range []struct {
		args      []string
		output    string
		committed bool
	}{
		{nil, "preview (rolled back)", false},
		{[]string{"-yes=false"}, "", false},
		{[]string{"-yes"}, "committed:", true},
		{[]string{"-yes"}, "", true},
	} {
		var out bytes.Buffer
		err := run(ctx, append([]string{"upgrade-v0.3.0"}, tc.args...), &out, lookup)
		if (err == nil) != (tc.output != "") || !strings.HasPrefix(out.String(), tc.output) {
			t.Fatalf("unexpected command result with %v", tc.args)
		}
		for _, s := range []string{url, keys, digest} {
			if strings.Contains(out.String(), s) || err != nil && strings.Contains(err.Error(), s) {
				t.Fatal("sensitive command output")
			}
		}
		var converted bool
		if err := db.Pool().QueryRowContext(ctx, `SELECT to_regclass('invocations') IS NOT NULL AND to_regclass('operations') IS NULL`).Scan(&converted); err != nil || converted != tc.committed {
			t.Fatalf("schema after %v: %v, %v", tc.args, converted, err)
		}
	}
}
