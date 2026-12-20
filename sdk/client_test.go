package coffer_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	coffer "github.com/luminyra/coffer/sdk"
)

const id = "0193b6a2-7c1e-7f00-8000-000000000001"

func TestNewValidatesBaseURL(t *testing.T) {
	for _, base := range []string{"", "ftp://x", "http://example.com", "https://u@x", "https://x/path", "https://x?q", "https://x#f", "::"} {
		if _, err := coffer.New(base); !errors.Is(err, coffer.ErrInvalid) {
			t.Errorf("New(%q) = %v, want ErrInvalid", base, err)
		}
	}
	for _, base := range []string{"https://coffer.example", "https://coffer.example/", "http://localhost:8174", "http://127.0.0.1:1"} {
		if _, err := coffer.New(base); err != nil {
			t.Errorf("New(%q) = %v", base, err)
		}
	}
}

func TestCalls(t *testing.T) {
	status := http.StatusOK
	var last *http.Request
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		last, body = r, nil
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(status)
		switch {
		case r.URL.Path == "/v1/operations/"+id:
			_, _ = w.Write([]byte(`{"id":"` + id + `","state":"succeeded","version":1,"issues":[{"number":1,"title":"t","state":"open"}]}`))
		case r.URL.Path == "/v1/credentials/"+id+"/unresolved":
			_, _ = w.Write([]byte(`[{"id":"x","request_id":"r","started_at":"2026-12-15T00:00:00Z"}]`))
		case r.URL.Path == "/v1/credentials/"+id+"/audit":
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/v1/credentials/"+id+"/approve":
			_, _ = w.Write([]byte(`{"id":"a1"}`))
		default:
			_, _ = w.Write([]byte(`{"id":"` + id + `","active":true,"version":2}`))
		}
	}))
	defer srv.Close()
	c, err := coffer.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	m, err := c.Register(ctx, "tok", "key-1", "s3cret")
	if err != nil || m.Version != 2 || !m.Active {
		t.Fatalf("Register = %+v, %v", m, err)
	}
	if last.Method != "POST" || last.Header.Get("Authorization") != "Bearer tok" || last.Header.Get("Idempotency-Key") != "key-1" || body["secret"] != "s3cret" {
		t.Errorf("Register sent %s %v %v", last.Method, last.Header, body)
	}
	if _, err := c.Describe(ctx, "tok", id); err != nil || last.Method != "GET" {
		t.Errorf("Describe: %v %s", err, last.Method)
	}
	if _, err := c.Rotate(ctx, "tok", id, coffer.Rotation{Expected: 1, Secret: "n"}); err != nil || last.URL.Path != "/v1/credentials/"+id+"/versions" {
		t.Errorf("Rotate: %v %s", err, last.URL.Path)
	}
	if _, err := c.Activate(ctx, "tok", id, coffer.Activation{Expected: 1, Candidate: 2}); err != nil {
		t.Error(err)
	}
	if _, err := c.Disable(ctx, "tok", id); err != nil {
		t.Error(err)
	}
	in := coffer.Invocation{Grant: "g", Repository: "123"}
	if _, err := c.Invoke(ctx, "tok", id, "k", in); err != nil || body["grant_id"] != "g" {
		t.Errorf("Invoke: %v %v", err, body)
	}
	if _, err := c.Recover(ctx, "tok", id, "k", in); err != nil {
		t.Error(err)
	}
	if a, err := c.Approve(ctx, "tok", id, "k", in); err != nil || a.ID != "a1" {
		t.Errorf("Approve = %v, %v", a, err)
	}
	if op, err := c.Operation(ctx, "tok", id); err != nil || len(op.Issues) != 1 {
		t.Errorf("Operation = %+v, %v", op, err)
	}
	if _, err := c.Audit(ctx, "tok", id); err != nil {
		t.Error(err)
	}
	if u, err := c.Unresolved(ctx, "tok", id); err != nil || len(u) != 1 || u[0].Request != "r" {
		t.Errorf("Unresolved = %v, %v", u, err)
	}
	if err := c.Resolve(ctx, "tok", id, coffer.Review{Operation: "o", Finding: "observed"}); err != nil {
		t.Error(err)
	}
	if _, err := c.Describe(ctx, "tok", "not-a-uuid"); !errors.Is(err, coffer.ErrInvalid) {
		t.Errorf("bad id: %v", err)
	}

	for code, want := range map[int]error{
		400: coffer.ErrInvalid, 401: coffer.ErrDenied, 403: coffer.ErrDenied, 404: coffer.ErrDenied,
		409: coffer.ErrConflict, 428: coffer.ErrApproval, 500: coffer.ErrUnavailable,
	} {
		status = code
		if _, err := c.Describe(ctx, "tok", id); !errors.Is(err, want) {
			t.Errorf("status %d: %v, want %v", code, err, want)
		}
	}
}

func TestUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) }))
	c, _ := coffer.New(srv.URL)
	if _, err := c.Describe(context.Background(), "tok", id); !errors.Is(err, coffer.ErrUnavailable) {
		t.Errorf("bad body: %v", err)
	}
	srv.Close()
	if _, err := c.Describe(context.Background(), "tok", id); !errors.Is(err, coffer.ErrUnavailable) {
		t.Errorf("closed server: %v", err)
	}
	if _, err := c.Register(context.Background(), "tok", "k", ""); !errors.Is(err, coffer.ErrUnavailable) {
		t.Errorf("closed server: %v", err)
	}
}

func TestNewWithClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":"` + id + `","active":true,"version":1}`))
	}))
	defer srv.Close()
	c, err := coffer.NewWithClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	if m, err := c.Describe(context.Background(), "token", id); err != nil || !m.Active {
		t.Fatal(m, err)
	}
	for _, origin := range []string{"", "ftp://x", "https://x/path", "https://u@x"} {
		if _, err := coffer.NewWithClient(origin, http.DefaultClient); !errors.Is(err, coffer.ErrInvalid) {
			t.Errorf("NewWithClient(%q) = %v", origin, err)
		}
	}
	if _, err := coffer.NewWithClient("http://coffer", nil); !errors.Is(err, coffer.ErrInvalid) {
		t.Error("nil client accepted")
	}
}

func TestTransportErrorKeepsCause(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c, err := coffer.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = c.Describe(ctx, "tok", id)
	if !errors.Is(err, coffer.ErrUnavailable) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Describe = %v, want ErrUnavailable wrapping context.Canceled", err)
	}
}
