package coffer

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/coffer/event"
	"github.com/luminyra/dove"
	"github.com/luminyra/hail"
)

func body(t event.Type) string {
	return `{"type":"` + string(t) + `","timestamp":"2026-12-25T13:00:00Z","data":{"appId":"a","userId":"machine_1","invocationId":"i1"}}`
}

func TestEvents(t *testing.T) {
	var got []string
	note := func(name string) func(context.Context, event.Message[event.ApprovalData]) error {
		return func(_ context.Context, m event.Message[event.ApprovalData]) error {
			got = append(got, name+" "+m.ID+" "+m.Data.InvocationID)
			if m.ID == "fails" {
				return errors.New("busy")
			}
			return nil
		}
	}
	e := Events{ApprovalRequested: note("requested"), ApprovalApproved: note("approved"), ApprovalDenied: note("denied"), ApprovalExpired: note("expired"),
		ApprovalCanceled: note("canceled")}
	for i, typ := range event.Types {
		if err := e.Handle(t.Context(), "e"+string(rune('1'+i)), []byte(body(typ))); err != nil {
			t.Error(typ, err)
		}
	}
	if want := []string{"requested e1 i1", "approved e2 i1", "denied e3 i1", "expired e4 i1", "canceled e5 i1"}; !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if err := (Events{}).Handle(t.Context(), "e", []byte(body(event.ApprovalDenied))); err != nil {
		t.Error("without a function", err)
	}
	if err := e.Handle(t.Context(), "e", []byte(body("grant.created"))); err != nil {
		t.Error("a type of later", err)
	}
	if err := e.Handle(t.Context(), "e", []byte("{")); !errors.Is(err, event.ErrMalformed) {
		t.Error(err)
	}
	if err := e.Dove()(t.Context(), dove.Message{ID: "e", Payload: []byte("{")}); err == nil {
		t.Error("taken for handled")
	}
	if err := e.Dove()(t.Context(), dove.Message{ID: "fails", Payload: []byte(body(event.ApprovalDenied))}); err == nil {
		t.Error("a failure is lost")
	}
	if got := Subjects("", "shop"); got != "coffer.events.shop.>" {
		t.Error(got)
	}

	if _, err := (Webhook{}).Handler(); err == nil {
		t.Error("no secret")
	}
	if _, err := (Webhook{Secrets: []string{"nope"}}).Handler(); err == nil || strings.Contains(err.Error(), "nope") {
		t.Error("a bad secret:", err)
	}
	secret, old := hail.NewSecret(), hail.NewSecret()
	h, err := Webhook{Events: e, Secrets: []string{old.Encode(), secret.Encode()}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}.Handler()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id, body string
		secret   hail.Secret
		want     int
	}{
		{"w1", body(event.ApprovalRequested), secret, http.StatusNoContent},
		{"w2", body(event.ApprovalRequested), old, http.StatusNoContent},
		{"w3", body(event.ApprovalRequested), hail.NewSecret(), http.StatusUnauthorized},
		{"fails", body(event.ApprovalRequested), secret, http.StatusInternalServerError},
		{"w4", "{", secret, http.StatusNoContent},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(c.body))
		hail.SetHeaders(r.Header, c.id, time.Now(), []byte(c.body), c.secret)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.id, w.Code, c.want)
		}
	}
}
