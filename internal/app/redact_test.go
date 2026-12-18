package app

import (
	"errors"
	"strings"
	"testing"

	"github.com/luminyra/cask"
)

func TestRedactKeepsCauseWithoutSecrets(t *testing.T) {
	for _, tc := range []struct {
		name string
		db   cask.PoolConfig
		err  string
	}{
		{"url", cask.PoolConfig{URL: "postgres://u:s3cr%21t@db/coffer"}, `cannot parse "postgres://u:s3cr%21t@db/coffer": relation missing`},
		{"escaped", cask.PoolConfig{URL: "postgres://u:s3cr%21t@db/coffer"}, "auth failed for s3cr!t: relation missing"},
		{"password", cask.PoolConfig{URL: "postgres://u@db/coffer", Password: "s3cr!t"}, "bad password s3cr!t: relation missing"},
		{"keyword", cask.PoolConfig{URL: "host=db user=u password=s3cr!t"}, "parse host=db password=s3cr!t: relation missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := redact("cannot open", errors.New(tc.err), tc.db).Error()
			if strings.Contains(got, "s3cr") || !strings.HasPrefix(got, "cannot open: ") || !strings.Contains(got, "relation missing") {
				t.Fatal(got)
			}
		})
	}
}
