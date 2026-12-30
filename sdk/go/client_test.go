package coffer_test

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	coffer "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/wake"
)

const id = "0194e6a0-0000-7000-8000-000000000001"

// serve answers every request with status and body, and keeps the request.
func serve(t *testing.T, status int, body string) (*coffer.Client, *string) {
	t.Helper()
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		got = strings.TrimSpace(fmt.Sprint(r.Method, " ", r.URL.RequestURI(), " ", r.Header.Get("Authorization"), " ", r.Header.Get("Idempotency-Key"), " ", string(data)))
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	c, err := coffer.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c, &got
}

func TestMe(t *testing.T) {
	c, got := serve(t, 200, `{"id":"u","name":"Ada","organization_id":"o","manager":true}`)
	me, err := c.Me(t.Context(), "t")
	if err != nil || *got != "GET /v1/me Bearer t" || me != (coffer.WhoAmI{ID: "u", Name: "Ada", Organization: "o", Manager: true}) {
		t.Error(*got, me, err)
	}
}

func TestRequests(t *testing.T) {
	c, got := serve(t, 200, "{}")
	list, listed := serve(t, 200, "[]")
	ctx := t.Context()
	for _, tc := range []struct {
		do   func() error
		want string
	}{
		{func() error {
			_, err := c.Invoke(ctx, "t", "r", coffer.Call{Action: "a", Params: jsontext.Value(`{"x":1}`)})
			return err
		}, `POST /v1/invocations Bearer t r {"action":"a","params":{"x":1}}`},
		{func() error { _, err := c.Invocation(ctx, "t", id); return err }, "GET /v1/invocations/" + id + " Bearer t"},
		{func() error {
			_, err := c.Register(ctx, "t", "r", coffer.Registration{Name: "n", Provider: "p", Kind: "token", Secret: "s"})
			return err
		}, `POST /v1/credentials Bearer t r {"name":"n","provider":"p","kind":"token","secret":"s"}`},
		{func() error { _, err := c.Destroy(ctx, "t", id, 3); return err }, "POST /v1/credentials/" + id + "/versions/3/destroy Bearer t"},
		{func() error { _, err := c.Disable(ctx, "t", id); return err }, "POST /v1/credentials/" + id + "/disable Bearer t"},
		{func() error { _, err := c.Approve(ctx, "t", id, "d"); return err }, `POST /v1/approvals/` + id + `/approve Bearer t  {"digest":"d"}`},
		{func() error { _, err := c.Deny(ctx, "t", id, ""); return err }, `POST /v1/approvals/` + id + `/deny Bearer t  {}`},
		{func() error { _, err := c.Resolve(ctx, "t", id, "absent", "e"); return err }, `POST /v1/invocations/` + id + `/resolve Bearer t  {"finding":"absent","evidence_ref":"e"}`},
		{func() error {
			_, err := c.Grants(ctx, "t", coffer.GrantFilter{Subject: "a&b"}, coffer.Paging{Cursor: "c", Limit: 5})
			return err
		}, "GET /v1/grants?cursor=c&limit=5&subject=a%26b Bearer t"},
		{func() error {
			_, err := c.Invocations(ctx, "t", coffer.InvocationFilter{Unreviewed: true, State: "unknown"}, coffer.Paging{Limit: 5})
			return err
		}, "GET /v1/invocations?limit=5&reviewed=false&state=unknown Bearer t"},
		{func() error {
			_, err := c.Invocations(ctx, "t", coffer.InvocationFilter{}, coffer.Paging{})
			return err
		}, "GET /v1/invocations Bearer t"},
		{func() error {
			_, err := c.Audit(ctx, "t", wake.Query{Stream: "ignored", Action: "x", Since: time.Unix(0, 0).UTC(), Limit: 2})
			return err
		}, "GET /v1/audit?action=x&limit=2&since=1970-01-01T00%3A00%3A00Z Bearer t"},
	} {
		if err := tc.do(); err != nil || *got != tc.want {
			t.Errorf("%v\n got %s\nwant %s", err, *got, tc.want)
		}
	}
	if _, err := list.Actions(ctx, "t"); err != nil || *listed != "GET /v1/actions Bearer t" {
		t.Error(err, *listed)
	}
}

func TestErrors(t *testing.T) {
	for status, want := range map[int]error{400: coffer.ErrInvalid, 401: coffer.ErrDenied, 403: coffer.ErrDenied, 404: coffer.ErrDenied,
		409: coffer.ErrConflict, 429: coffer.ErrLimited, 500: coffer.ErrUnavailable, 503: coffer.ErrUnavailable, 302: coffer.ErrUnavailable} {
		c, _ := serve(t, status, `{"detail":"what is wrong"}`)
		if _, err := c.Actions(t.Context(), "t"); !errors.Is(err, want) || !strings.Contains(err.Error(), "what is wrong") {
			t.Errorf("%d: %v", status, err)
		}
		c, _ = serve(t, status, "<html>")
		if _, err := c.Actions(t.Context(), "t"); !errors.Is(err, want) {
			t.Errorf("%d: %v", status, err)
		}
	}
	c, _ := serve(t, 200, "{")
	if _, err := c.Invocation(t.Context(), "t", id); !errors.Is(err, coffer.ErrUnavailable) {
		t.Error(err)
	}
	if _, err := c.Invocation(t.Context(), "t", "../credentials"); !errors.Is(err, coffer.ErrInvalid) {
		t.Error(err)
	}
}

func TestNoRedirects(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	server := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer server.Close()
	plain, err := coffer.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	with, err := coffer.NewWithClient(server.URL, &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*coffer.Client{plain, with} {
		if _, err := c.Register(t.Context(), "t", "r", coffer.Registration{Secret: "s"}); !errors.Is(err, coffer.ErrUnavailable) || reached {
			t.Error(err, reached)
		}
	}
}

func TestOrigins(t *testing.T) {
	for origin, want := range map[string]bool{"https://coffer.example": true, "https://coffer.example/": true, "http://127.0.0.1:8174": true, "http://localhost:1": true,
		"http://coffer.example": false, "https://u:p@coffer.example": false, "https://coffer.example/x": false, "https://coffer.example?x": false, "": false, "coffer": false} {
		if _, err := coffer.New(origin); (err == nil) != want {
			t.Errorf("%q: %v", origin, err)
		}
	}
	if _, err := coffer.NewWithClient("http://coffer.internal", &http.Client{}); err != nil {
		t.Error(err)
	}
	if _, err := coffer.NewWithClient("https://coffer.example", nil); err == nil {
		t.Error("no client")
	}
}
