package coffer_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luminyra/coffer/sdk/go"
)

func TestWaitInvocation(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer u" {
			t.Error("unexpected request")
		}
		states := []string{"waiting", "approved", "pending", "pending", "success"}
		fmt.Fprintf(w, `{"id":%q,"state":%q}`, id, states[calls.Add(1)-1])
	}))
	defer server.Close()
	c, err := coffer.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"approved", "pending"} {
		v, err := c.WaitApproval(t.Context(), "u", id, time.Millisecond)
		if err != nil || v.State != state {
			t.Fatal(v, err)
		}
	}
	v, err := c.WaitInvocation(t.Context(), "u", id, time.Millisecond)
	if err != nil || v.State != "success" || calls.Load() != 5 {
		t.Fatal(v, err)
	}
}
func TestWaitStops(t *testing.T) {
	for _, state := range []string{"denied", "approved", "failed", "unknown"} {
		c, _ := serve(t, 200, fmt.Sprintf(`{"id":%q,"state":%q}`, id, state))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		v, err := c.WaitInvocation(ctx, "u", id, time.Hour)
		cancel()
		if err != nil || v.State != state {
			t.Fatal(v, err)
		}
	}
	for _, body := range []string{`{"id":"wrong","state":"success"}`, fmt.Sprintf(`{"id":%q,"state":"other"}`, id)} {
		c, _ := serve(t, 200, body)
		if _, err := c.WaitApproval(t.Context(), "u", id, time.Second); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
	c, got := serve(t, 200, "{}")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.WaitApproval(ctx, "u", id, 0); !errors.Is(err, context.Canceled) || *got != "" {
		t.Fatal(err, *got)
	}
}
