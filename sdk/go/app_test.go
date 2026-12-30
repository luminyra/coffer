package coffer_test

import (
	"context"
	"errors"
	"testing"

	"github.com/luminyra/coffer/event"
	coffer "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/dove"
	"github.com/luminyra/resil"
)

// A receiver that names its app is told of that app's events alone, and a
// consumer gives up on another's.
func TestEventsOfOneApp(t *testing.T) {
	told := 0
	e := coffer.Events{ApprovalDenied: func(context.Context, event.Message[event.ApprovalData]) error { told++; return nil }}
	for _, c := range []struct {
		app, body string
		ok        bool
	}{
		{"shop", `{"type":"approval.denied","data":{"appId":"shop"}}`, true},
		{"", `{"type":"approval.denied","data":{"appId":"shop"}}`, true},
		{"blog", `{"type":"approval.denied","data":{"appId":"shop"}}`, false},
		{"shop", `{"type":"approval.denied","data":{}}`, false},
	} {
		told, e.AppID = 0, c.app
		err := e.Handle(t.Context(), "e1", []byte(c.body))
		if (err == nil) != c.ok || (told == 1) != c.ok || err != nil && !errors.Is(err, event.ErrMalformed) {
			t.Errorf("app %q, %s: told %d times, %v", c.app, c.body, told, err)
		}
	}
	e.AppID = "blog"
	if err := e.Dove()(t.Context(), dove.Message{ID: "e1", Payload: []byte(`{"type":"approval.denied","data":{"appId":"shop"}}`)}); !resil.IsStop(err) {
		t.Errorf("another app's event is tried again: %v", err)
	}
}
