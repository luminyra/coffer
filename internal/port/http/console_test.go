package http

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/dock/httptools"
	"github.com/luminyra/dock/httptools/httptoolstest"
	"github.com/luminyra/wake"
)

// Every route has a tool, so that an AI can do what the console can, or a
// reason to have none. What is for managers alone always has one.
func TestEveryRouteHasATool(t *testing.T) {
	h := &Handler{svc: application.New(application.Options{})}
	excluded := map[string]string{
		"GET /v1/actions":      "for agents, who have /mcp; list_providers has every action",
		"POST /v1/invocations": "for agents, who have /mcp: a manager is refused",
	}
	var routes []string
	h.routes(func(pattern string, _ Endpoint, manager bool) {
		routes = append(routes, pattern)
		if manager && excluded[pattern] != "" {
			t.Errorf("%s is for managers and has no tool", pattern)
		}
	})
	httptoolstest.Complete(t, routes, consoleTools(), excluded)
	if _, err := New(h.svc, Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestLabeled(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set("User-Agent", "mcp deck-mcp (an-assistant)")
	if o := wake.OriginFrom(labeled(r).Context()); o != (wake.Origin{}) {
		t.Errorf("the console: %+v", o)
	}
	r.Header.Set(httptools.HeaderVia, "mcp")
	if o := wake.OriginFrom(labeled(r).Context()); o != (wake.Origin{Client: wake.Client{UserAgent: "mcp deck-mcp (an-assistant)"}}) {
		t.Errorf("an AI: %+v", o)
	}
}
