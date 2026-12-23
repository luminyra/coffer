//go:build integration

package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
	"uuid"

	"github.com/luminyra/cask/casktest"
	"github.com/luminyra/seal/safe"
)

// TestRun starts the whole process on a schema of its own and checks the
// probes, the metrics and the problem responses of the API.
func TestRun(t *testing.T) {
	key := safe.GenerateKey()
	lookup := env(map[string]string{
		"COFFER_DATABASE_URL":  casktest.URL(t, "COFFER_TEST_DATABASE_URL"),
		"COFFER_WARD_ORIGIN":   "http://127.0.0.1:1",
		"COFFER_KEYS":          "1:" + key,
		"COFFER_DIGEST_KEY":    key,
		"COFFER_ADDR":          "127.0.0.1:0",
		"COFFER_INTERNAL_ADDR": "127.0.0.1:0",
	})
	ctx, stop := context.WithCancel(context.Background())
	addrs := make(chan map[string]net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- Run(ctx, nil, Options{Version: "test", Log: io.Discard, Lookup: lookup, Started: func(m map[string]net.Addr) { addrs <- m }})
	}()
	var bound map[string]net.Addr
	select {
	case bound = <-addrs:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(30 * time.Second):
		t.Fatal("not started")
	}
	get := func(listener, path string) *http.Response {
		res, err := http.Get(fmt.Sprintf("http://%s%s", bound[listener], path))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	for _, path := range []string{"/livez", "/readyz", "/metrics"} {
		if res := get("internal", path); res.StatusCode != 200 {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
	}
	res := get("api", "/v1/credentials/"+uuid.NewV7().String())
	if res.StatusCode != 401 || res.Header.Get("Content-Type") != "application/problem+json" {
		t.Fatalf("unauthenticated: %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	count, err := VerifyAudit(ctx, nil, Options{Log: io.Discard, Lookup: lookup})
	if err != nil || count != 0 {
		t.Fatal(count, err)
	}
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
