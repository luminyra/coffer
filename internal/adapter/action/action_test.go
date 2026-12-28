package action

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luminyra/trans/client"
)

const secret = "test-only_credential+/=0123456789"

func builtin(t testing.TB) *Catalog {
	t.Helper()
	c, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fake is a provider: requests to https://api.github.com arrive at handler,
// and requests to anywhere else fail the test.
func fake(t testing.TB, handler http.HandlerFunc) (*Engine, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		handler(w, r)
	}))
	t.Cleanup(server.Close)
	at, _ := url.Parse(server.URL)
	e, err := NewEngine(builtin(t), roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" {
			t.Errorf("a request to %s", r.URL)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+secret {
			t.Errorf("authorization %q", got)
		}
		there := r.Clone(r.Context())
		there.URL.Scheme, there.URL.Host = at.Scheme, at.Host
		return http.DefaultTransport.RoundTrip(there)
	}))
	if err != nil {
		t.Fatal(err)
	}
	return e, &calls
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func do(t testing.TB, e *Engine, name, params string) Outcome {
	t.Helper()
	a := e.Action(name)
	p, err := a.Bind([]byte(params))
	if err != nil {
		t.Fatal(err)
	}
	return e.Do(t.Context(), a, p, secret)
}

func TestBuiltinRequests(t *testing.T) {
	var got string
	e, _ := fake(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.URL.RequestURI() + " " + string(body)
		if r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("X-GitHub-Api-Version") == "" {
			t.Error("headers", r.Header)
		}
		fmt.Fprint(w, "{}")
	})
	for _, tc := range []struct{ action, params, want string }{
		{"github.issues.list", `{"repository":"123"}`, "GET /repositories/123/issues "},
		{"github.issues.list", `{"repository":123,"state":"all","labels":"a b,c&d=e","page":2,"per_page":50}`, "GET /repositories/123/issues?labels=a+b%2Cc%26d%3De&page=2&per_page=50&state=all "},
		{"github.issues.get", `{"repository":"123","number":7}`, "GET /repositories/123/issues/7 "},
		{"github.issues.comments", `{"repository":"123","number":7}`, "GET /repositories/123/issues/7/comments "},
		{"github.issues.create", `{"repository":"123","title":"T"}`, `POST /repositories/123/issues {"title":"T"}`},
		{"github.issues.comment", `{"repository":"123","number":7,"body":"a\n\"b\" ../"}`, `POST /repositories/123/issues/7/comments {"body":"a\n\"b\" ../"}`},
		{"github.pulls.get", `{"repository":"123","number":7}`, "GET /repositories/123/pulls/7 "},
		{"github.pulls.files", `{"repository":"123","number":7}`, "GET /repositories/123/pulls/7/files "},
		{"github.runs.list", `{"repository":"123","branch":"x/y?z","status":"failure"}`, "GET /repositories/123/actions/runs?branch=x%2Fy%3Fz&status=failure "},
	} {
		do(t, e, tc.action, tc.params)
		if got != tc.want {
			t.Errorf("%s %s:\n got %s\nwant %s", tc.action, tc.params, got, tc.want)
		}
	}
	if n := len(e.Names()); n != 8 {
		t.Errorf("%d actions", n)
	}
}

// Parameters cannot name another resource, host or header, and what is not
// described is refused rather than ignored.
func TestBindRefuses(t *testing.T) {
	c := builtin(t)
	for _, tc := range []struct{ action, params string }{
		{"github.issues.list", ``}, {"github.issues.list", `[]`}, {"github.issues.list", `null`}, {"github.issues.list", `{}`},
		{"github.issues.list", `{"repository":"123"} {}`},
		{"github.issues.list", `{"repository":"123","repository":"124"}`},
		{"github.issues.list", `{"repository":"123","Repository":"124"}`},
		{"github.issues.list", `{"repository":"123","host":"evil.example"}`},
		{"github.issues.list", `{"repository":"123","authorization":"x"}`},
		{"github.issues.list", `{"repository":["123","124"]}`},
		{"github.issues.list", `{"repository":"0"}`}, {"github.issues.list", `{"repository":"0123"}`}, {"github.issues.list", `{"repository":"-1"}`},
		{"github.issues.list", `{"repository":1.0}`}, {"github.issues.list", `{"repository":1e3}`}, {"github.issues.list", `{"repository":null}`},
		{"github.issues.list", `{"repository":"123/../124"}`}, {"github.issues.list", `{"repository":"123%2f124"}`}, {"github.issues.list", `{"repository":".."}`},
		{"github.issues.list", `{"repository":"123?x"}`}, {"github.issues.list", `{"repository":"123#x"}`}, {"github.issues.list", `{"repository":"123\n"}`},
		{"github.issues.list", `{"repository":"１２３"}`}, {"github.issues.list", `{"repository":"12345678901234567890"}`},
		{"github.issues.list", `{"repository":"123","state":"OPEN"}`}, {"github.issues.list", `{"repository":"123","state":""}`},
		{"github.issues.list", `{"repository":"123","per_page":101}`}, {"github.issues.list", `{"repository":"123","page":0}`},
		{"github.issues.list", `{"repository":"123","page":"2"}`}, {"github.issues.list", `{"repository":"123","labels":"a\r\nX: y"}`},
		{"github.issues.get", `{"repository":"123"}`}, {"github.issues.get", `{"repository":"123","number":"7/../../124"}`}, {"github.issues.get", `{"repository":"123","number":-7}`},
		{"github.issues.get", `{"repository":"123","number":1.5}`}, {"github.issues.get", `{"repository":"123","number":99999999999999999999}`},
		{"github.issues.create", `{"repository":"123"}`}, {"github.issues.create", `{"repository":"123","title":"a\nb"}`},
		{"github.issues.create", `{"repository":"123","title":"` + strings.Repeat("a", 257) + `"}`},
		{"github.issues.comment", `{"repository":"123","number":1,"body":"a` + "\u202e" + `b"}`},
		{"github.issues.comment", `{"repository":"123","number":1,"body":"a\u0000b"}`},
		{"github.issues.comment", `{"repository":"123","number":1,"body":"\ud800"}`},
		{"github.issues.comment", `{"repository":"123","number":1,"body":{"a":1}}`},
	} {
		p, err := c.Action(tc.action).Bind([]byte(tc.params))
		if !errors.Is(err, ErrParams) {
			t.Errorf("%s %s: %v %v", tc.action, tc.params, p, err)
		}
	}
}

// Text that hides something from whoever approves it is refused if nobody
// needs it, and pointed out otherwise.
func TestHidden(t *testing.T) {
	a := builtin(t).Action("github.issues.comment")
	bind := func(s string) error {
		raw, _ := json.Marshal(map[string]any{"repository": "1", "number": 1, "body": s})
		_, err := a.Bind(raw)
		return err
	}
	for _, r := range []rune{0, 0x1b, 0x7f, 0x85, 0x061c, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2066, 0x2069, 0x206a, 0x206f, 0xfdd0, 0xfeff, 0xfff9, 0xfffb, 0xffff, 0x1fffe,
		0xe0000, 0xe0001, 0xe0020, 0xe0041, 0xe007f, 0xe0080, 0xe01f0, 0xe0fff} {
		if s := "a" + string(r) + "b"; bind(s) == nil || Legible(s) != "a\ufffdb" || OneLine(s) {
			t.Errorf("U+%04X is allowed", r)
		}
	}
	for _, r := range []rune{0xad, 0x034f, 0x115f, 0x1160, 0x17b4, 0x180b, 0x180e, 0x200b, 0x200c, 0x200d, 0x2060, 0x2061, 0x2064, 0x2800, 0x3164, 0xfe00, 0xfe0f, 0xffa0, 0xe000, 0xe0100, 0xe01ef, 0x1d173, 0x0378,
		0x2d7f, 0x16fe4, 0x1d159, 0xfffc, 0xa0, 0x1680, 0x2003, 0x200a, 0x202f, 0x205f, 0x3000} {
		s := "é" + string(r) + "b"
		if err := bind(s); err != nil || Legible(s) != s || !OneLine(s) {
			t.Errorf("U+%04X is refused: %v", r, err)
		}
		if marks, n := Hidden(s); n != 1 || len(marks) != 1 || marks[0] != (Mark{At: 1, Code: fmt.Sprintf("U+%04X", r)}) {
			t.Errorf("U+%04X: %v %d", r, marks, n)
		}
	}
	for _, s := range []string{"plain\n\tline\r\n", "中文，标点。", "עברית and العربية", "नमस्ते e\u0301", "😀 → ½ €"} {
		if marks, n := Hidden(s); bind(s) != nil || n != 0 || marks != nil {
			t.Errorf("%q: %v", s, marks)
		}
	}
	for _, s := range []string{"a\rb", "a\r", "a\r\r\nb"} {
		if bind(s) == nil {
			t.Errorf("%q is allowed", s)
		}
	}
	if marks, n := Hidden(strings.Repeat("\u200b", 250)); n != 250 || len(marks) != 100 || marks[99].At != 99 {
		t.Error(n, len(marks))
	}
}

// The console has a test with the same texts, in lib/marks.test.ts.
func TestHiddenAsInTheConsole(t *testing.T) {
	raw, err := os.ReadFile("testdata/hidden.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Text  string `json:"text"`
		Marks []struct {
			At   int    `json:"at"`
			Code string `json:"code"`
		} `json:"marks"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatal(len(cases), err)
	}
	for _, c := range cases {
		var want []Mark
		for _, m := range c.Marks {
			want = append(want, Mark(m))
		}
		if got, n := Hidden(c.Text); n != len(want) || !slices.Equal(got, want) {
			t.Errorf("%+q: %v, want %v", c.Text, got, want)
		}
	}
}

// The log gets the kind of an error in coffer's own words.
func TestCause(t *testing.T) {
	for want, r := range map[string]response{
		"":                    {},
		"too_large":           {err: errTooLarge},
		"timeout":             {err: &url.Error{Op: "Post", URL: "u", Err: context.DeadlineExceeded}},
		"canceled":            {err: &url.Error{Op: "Post", URL: "u", Err: context.Canceled}},
		"address_refused":     {err: fmt.Errorf("dial: %w", client.ErrBlocked)},
		"name_not_resolved":   {err: &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host"}}},
		"certificate_refused": {err: &tls.CertificateVerificationError{Err: errors.New("unknown authority")}},
		"not_connected":       {err: &net.OpError{Op: "dial", Err: errors.New("refused")}},
		"connection_lost":     {err: io.ErrUnexpectedEOF, sent: true},
		"malformed_response":  {err: errors.New("malformed HTTP response " + secret), sent: true},
	} {
		if got := r.cause(); got != want {
			t.Errorf("%v: %q, want %q", r.err, got, want)
		}
	}
}

func TestCanonical(t *testing.T) {
	a := builtin(t).Action("github.issues.list")
	for _, s := range []string{`{"repository":"123","state":"all","page":2}`, ` { "page" : 2, "state":"\u0061ll", "repository": 123 } `} {
		p, err := a.Bind([]byte(s))
		if err != nil || string(p.Canonical()) != `{"page":2,"repository":"123","state":"all"}` {
			t.Errorf("%s: %s %v", s, p.Canonical(), err)
		}
	}
}

func TestListResult(t *testing.T) {
	e, _ := fake(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-GitHub-Request-Id", "ABC:1")
		w.Header().Set("Link", `<https://evil.example/?page=9>; rel="next", <https://api.github.com/x?page=9>; rel="last"`)
		fmt.Fprint(w, `[
 {"number":2,"title":"first","state":"open","body":"left out","user":{"login":"ada","email":"left@out"},"labels":[{"name":"bug","url":"left out"},"odd"],"assignees":[],"milestone":{"secret":1}},
 {"number":3,"title":"a pull request","pull_request":{}}]`)
	})
	out := do(t, e, "github.issues.list", `{"repository":"123","page":3}`)
	want := `{"items":[{"assignees":[],"labels":[{"name":"bug"}],"number":2,"state":"open","title":"first","user":{"login":"ada"}}],"next_page":4}`
	if out.State != Success || out.Reason != "" || string(out.Result) != want || out.Status != 200 || out.UpstreamID != "ABC:1" {
		t.Fatalf("%+v\n%s", out, out.Result)
	}
	// A described field that turns out to hold an object is left out, and
	// large numbers stay whole.
	e, _ = fake(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"workflow_runs":[{"id":9007199254740993,"name":{"nested":"left out"},"conclusion":null}],"total_count":1}`)
	})
	if out := do(t, e, "github.runs.list", `{"repository":"123"}`); string(out.Result) != `{"items":[{"conclusion":null,"id":9007199254740993}]}` {
		t.Fatalf("%+v\n%s", out, out.Result)
	}
}

// A write whose outcome is in doubt is unknown; a read never is.
func TestStates(t *testing.T) {
	big := `{"number":1,"title":"` + strings.Repeat("x", maxResult) + `"}`
	huge := `{"title":"` + strings.Repeat("x", maxResponse) + `"}`
	for _, tc := range []struct {
		name          string
		status        int
		header, body  string
		read, written State
		reason        string
	}{
		{"created", 201, "", `{"number":1}`, Success, Success, ""},
		{"not json", 200, "", `<html>`, Failed, Success, ReasonUnreadable},
		{"two values", 200, "", `{}{}`, Failed, Success, ReasonUnreadable},
		{"an array", 200, "", `[]`, Failed, Success, ReasonUnreadable},
		{"empty", 204, "", ``, Failed, Success, ReasonUnreadable},
		{"large", 200, "", huge, Failed, Success, ReasonTooLarge},
		{"redirect", 302, "Location: https://evil.example/", ``, Failed, Failed, ReasonRedirected},
		{"redirect kept method", 307, "Location: http://169.254.169.254/", ``, Failed, Failed, ReasonRedirected},
		{"bad credential", 401, "", `{"message":"` + secret + `"}`, Failed, Failed, ReasonRejected},
		{"forbidden", 403, "", ``, Failed, Failed, ReasonForbidden},
		{"secondary limit", 403, "Retry-After: 60", ``, Failed, Failed, ReasonRateLimited},
		{"spent limit", 403, "X-RateLimit-Remaining: 0", ``, Failed, Failed, ReasonRateLimited},
		{"too many", 429, "", ``, Failed, Failed, ReasonRateLimited},
		{"missing", 404, "", ``, Failed, Failed, ReasonNotFound},
		{"invalid", 422, "", ``, Failed, Failed, ReasonInvalid},
		{"broken", 502, "", ``, Failed, Unknown, ReasonProvider},
		{"timed out on the way", 408, "", ``, Failed, Unknown, ReasonProvider},
	} {
		e, calls := fake(t, func(w http.ResponseWriter, _ *http.Request) {
			if name, value, ok := strings.Cut(tc.header, ": "); ok {
				w.Header().Set(name, value)
			}
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		})
		read := do(t, e, "github.issues.get", `{"repository":"123","number":1}`)
		written := do(t, e, "github.issues.create", `{"repository":"123","title":"x"}`)
		if read.State != tc.read || written.State != tc.written || read.Reason != tc.reason || written.Reason != tc.reason || calls.Load() != 2 {
			t.Errorf("%s: read %s %s, written %s %s, %d calls", tc.name, read.State, read.Reason, written.State, written.Reason, calls.Load())
		}
		if tc.reason != "" && (read.Result != nil || written.Result != nil) {
			t.Errorf("%s: a result beside a reason", tc.name)
		}
	}
	e, _ := fake(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, big) })
	if out := do(t, e, "github.issues.get", `{"repository":"123","number":1}`); out.State != Failed || out.Reason != ReasonTooLarge {
		t.Errorf("%s %s", out.State, out.Reason)
	}
	// The connection breaks after the request was sent.
	e, calls := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	})
	if out := do(t, e, "github.issues.create", `{"repository":"123","title":"x"}`); out.State != Unknown || out.Reason != ReasonInterrupted || calls.Load() != 1 {
		t.Errorf("broken connection: %+v, %d calls", out, calls.Load())
	}
	// It never opened, so nothing can have happened.
	e, _ = NewEngine(builtin(t), roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("no route") }))
	if out := do(t, e, "github.issues.create", `{"repository":"123","title":"x"}`); out.State != Failed || out.Reason != ReasonUnreachable {
		t.Errorf("unreachable: %+v", out)
	}
}

func everyByte(format string) string {
	var b strings.Builder
	for _, c := range []byte(secret) {
		fmt.Fprintf(&b, format, c)
	}
	return b.String()
}

// The credential does not come back in any returned field, in any of the
// forms a service might write it.
func TestSecretInResponse(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	for name, text := range map[string]string{
		"plain":             "token " + secret + ".",
		"query":             url.QueryEscape(secret),
		"path":              url.PathEscape(secret),
		"hex":               hex.EncodeToString([]byte(secret)),
		"upper hex":         strings.ToUpper(hex.EncodeToString([]byte(secret))),
		"base64":            b64([]byte(secret)),
		"base64 basic":      b64([]byte("x:" + secret)),
		"base64 user":       b64([]byte("user:" + secret)),
		"base64 in a text":  b64([]byte("Bearer " + secret + " and more")),
		"base64url":         base64.RawURLEncoding.EncodeToString([]byte("a" + secret + "zz")),
		"base64 off by one": b64([]byte("ab" + secret)),
		"lower query":       "x=100%&y=" + strings.ToLower(url.QueryEscape("+/=")) + strings.NewReplacer("+", "%2b", "/", "%2f", "=", "%3d").Replace(secret),
		"all percent":       everyByte("%%%02x"),
		"html":              html.EscapeString("<" + secret + ">"),
		"html decimal":      everyByte("&#%d;"),
		"html hex":          everyByte("&#x%x;"),
		"html names":        strings.NewReplacer("+", "&plus;", "/", "&sol;", "=", "&equals;", "_", "&lowbar;").Replace(secret),
	} {
		body, _ := json.Marshal(map[string]any{"number": 1, "title": "fine", "body": text, "labels": []any{}})
		e, _ := fake(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-GitHub-Request-Id", text)
			w.Write(body)
		})
		out := do(t, e, "github.issues.get", `{"repository":"123","number":1}`)
		if out.State != Failed || out.Reason != ReasonSecretEchoed || out.Result != nil || out.UpstreamID != "" {
			t.Errorf("%s: %+v", name, out)
		}
	}
	// Escapes are JSON's, not the secret's disguise.
	e, _ := fake(t, func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"number":1,"labels":[{"name":"\u%04x%s"}]}`, secret[0], secret[1:])
	})
	if out := do(t, e, "github.issues.get", `{"repository":"123","number":1}`); out.Reason != ReasonSecretEchoed {
		t.Errorf("escaped: %+v", out)
	}
	// In a field that is not returned it does no harm.
	e, _ = fake(t, func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `{"number":1,"token":%q}`, secret) })
	if out := do(t, e, "github.issues.get", `{"repository":"123","number":1}`); out.State != Success || string(out.Result) != `{"number":1}` {
		t.Errorf("left out: %+v", out)
	}
}

// The engine of a running coffer connects to no internal address, whatever
// the provider's name resolves to, to no other port, and to no proxy.
func TestInternalAddresses(t *testing.T) {
	var reached atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer server.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached.Add(1) }))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	for _, origin := range []string{server.URL, "https://localhost", "https://127.0.0.1", "https://10.0.0.1", "https://169.254.169.254", "https://[::1]", "https://[::ffff:127.0.0.1]", "https://192.168.1.1", "https://100.64.0.1"} {
		c := builtin(t)
		u, _ := url.Parse(origin)
		c.Providers["github"].Origin, c.Providers["github"].origin = origin, u
		e, err := NewEngine(c, nil)
		if err != nil {
			t.Fatal(err)
		}
		if out := do(t, e, "github.issues.create", `{"repository":"123","title":"x"}`); out.State != Failed || out.Reason != ReasonUnreachable {
			t.Errorf("%s: %+v", origin, out)
		}
	}
	if reached.Load() != 0 {
		t.Fatal("reached an internal address or the proxy")
	}
}

func TestWait(t *testing.T) {
	for _, tc := range []struct {
		status   int
		name     string
		value    string
		min, max time.Duration
	}{
		{429, "", "", time.Minute, time.Minute}, {429, "Retry-After", "30", 30 * time.Second, 30 * time.Second}, {403, "Retry-After", "999999", time.Hour, time.Hour},
		{429, "Retry-After", "-5", time.Second, time.Second}, {429, "Retry-After", "soon", time.Minute, time.Minute},
		{429, "X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(10*time.Minute).Unix(), 10), 9 * time.Minute, 10 * time.Minute},
		{403, "", "", 0, 0}, {500, "Retry-After", "30", 0, 0}, {200, "Retry-After", "30", 0, 0},
	} {
		e, _ := fake(t, func(w http.ResponseWriter, _ *http.Request) {
			if tc.name != "" {
				w.Header().Set(tc.name, tc.value)
			}
			w.WriteHeader(tc.status)
		})
		if out := do(t, e, "github.issues.get", `{"repository":"123","number":1}`); out.Wait < tc.min || out.Wait > tc.max {
			t.Errorf("%d %s %s: %s", tc.status, tc.name, tc.value, out.Wait)
		}
	}
}

func TestResolveAndCheck(t *testing.T) {
	var path, body string
	status := 200
	e, calls := fake(t, func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.RequestURI()
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	})
	a := e.Action("github.issues.list")
	for value, want := range map[string]bool{
		"acme/site": true, "a/b.c_d-e": true, "acme/..": false, "acme/.": false, "acme": false, "acme/site/x": false, "../x": false,
		"acme/a%2f": false, "acme/site?x": false, "acme//site": false, "123": false, "": false, "acme/site\n": false,
	} {
		if got := a.Resolvable("repository", value); got != want {
			t.Errorf("%q: %v", value, got)
		}
	}
	body = `{"id":123,"full_name":"Acme/Site"}`
	id, label, reason := e.Resolve(t.Context(), a, "repository", "acme/site", secret)
	if id != "123" || label != "Acme/Site" || reason != "" || path != "/repos/acme/site" {
		t.Fatal(id, label, reason, path)
	}
	for _, body = range []string{`{}`, `[]`, `x`, `{"id":"123","full_name":"a/b"}`, `{"id":-1,"full_name":"a/b"}`, `{"id":1.5,"full_name":"a/b"}`, `{"id":123,"full_name":"` + secret + `"}`} {
		if id, label, reason := e.Resolve(t.Context(), a, "repository", "acme/site", secret); reason != ReasonUnreadable || id != "" || label != "" {
			t.Errorf("%s: %q %q %q", body, id, label, reason)
		}
	}
	if reason := e.Check(t.Context(), "github", secret); reason != "" || path != "/rate_limit" {
		t.Error(reason, path)
	}
	body = `{"id":123,"full_name":"a/b"}`
	for code, want := range map[int]string{401: ReasonRejected, 301: ReasonRedirected, 404: ReasonNotFound, 503: ReasonProvider} {
		status = code
		if _, _, reason := e.Resolve(t.Context(), a, "repository", "acme/site", secret); reason != want {
			t.Errorf("resolve %d: %s", code, reason)
		}
		if reason := e.Check(t.Context(), "github", secret); reason != want {
			t.Errorf("check %d: %s", code, reason)
		}
	}
	if calls.Load() == 0 {
		t.Error("no calls")
	}
}

// A description that would let a parameter choose where the credential goes,
// or a grant reach everything, does not load.
func TestCatalogRefuses(t *testing.T) {
	const good = `
[providers.p]
origin = "https://api.example.com"
auth = "bearer"
check = "/me"
[actions."p.thing.get"]
title = "T"
description = "D"
provider = "p"
version = 1
effect = "read"
method = "GET"
path = "/things/{thing}"
returns = ["id", "owner.name"]
[actions."p.thing.get".params]
thing = { in = "path", type = "id", scope = true }
note = { in = "query", type = "string" }
`
	// Parameters for the cases that name them in the path.
	const more = `
[providers.p.params]
part = { in = "path", type = "integer", within = "thing" }
owner = { in = "path", type = "id" }
loose = { in = "path", type = "integer" }
nested = { in = "path", type = "id", within = "thing" }
deeper = { in = "path", type = "id", within = "nested" }
`
	for _, path := range []string{"/things/{thing}", "/things/{thing}/parts/{part}", "/things/{thing}/x/{nested}/{part}"} {
		if _, err := Parse([]byte(strings.Replace(good+more, "/things/{thing}", path, 1))); err != nil {
			t.Fatal(path, err)
		}
	}
	for _, tc := range [][2]string{
		{`https://api.example.com`, `http://api.example.com`}, {`https://api.example.com`, `https://api.example.com/`}, {`https://api.example.com`, `https://u:p@api.example.com`},
		{`https://api.example.com`, `https://api.example.com?x`}, {`https://api.example.com`, `https://`}, {`https://api.example.com`, `https://API.example.com:443/x`},
		{`https://api.example.com`, `https://127.0.0.1`}, {`https://api.example.com`, `https://10.0.0.1`}, {`https://api.example.com`, `https://127.1`}, {`https://api.example.com`, `https://2130706433`},
		{`https://api.example.com`, `https://0x7f.0x1`}, {`https://api.example.com`, `https://[::1]`}, {`https://api.example.com`, `https://8.8.8.8`}, {`https://api.example.com`, `https://localhost`},
		{`https://api.example.com`, `https://api.localhost`}, {`https://api.example.com`, `https://vault.internal`}, {`https://api.example.com`, `https://nas.local`}, {`https://api.example.com`, `https://api.example.com:8443`},
		{`https://api.example.com`, `https://api.example.com:443`}, {`https://api.example.com`, `https://API.example.com`}, {`https://api.example.com`, `https://api.example.com.`},
		{`auth = "bearer"`, `auth = "none"`}, {`check = "/me"`, `check = "me"`}, {`check = "/me"`, `check = "/../me"`},
		{`check = "/me"`, "check = \"/me\"\nheaders = { Authorization = \"x\" }"}, {`check = "/me"`, "check = \"/me\"\nheaders = { host = \"x\" }"},
		{`/things/{thing}`, `/things/{thing}/../{thing}`}, {`/things/{thing}`, `/things/{thing}.json`}, {`/things/{thing}`, `/things/{other}`}, {`/things/{thing}`, `things/{thing}`},
		{`/things/{thing}`, `/things`}, {`/things/{thing}`, `/things/{thing}?a=b`}, {`/things/{thing}`, `//evil.example/{thing}`},
		// Every segment that varies is a scope or inside one before it.
		{`/things/{thing}`, `/owners/{owner}/things/{thing}`},
		{`/things/{thing}`, `/things/{thing}/parts/{loose}`}, {`/things/{thing}`, `/parts/{part}/things/{thing}`}, {`/things/{thing}`, `/things/{thing}/parts/{nested}/{deeper}`},
		{`scope = true`, `scope = true, within = "thing"`}, {`scope = true`, `within = "thing"`}, {`note = { in = "query", type = "string" }`, `note = { in = "query", type = "string", within = "thing" }`},
		// A query is easily overlooked by the provider.
		{`note = { in = "query", type = "string" }`, `note = { in = "query", type = "id", scope = true, required = true }`},
		{`check = "/me"`, "check = \"/me\"\nheaders = { X-HTTP-Method-Override = \"DELETE\" }"}, {`check = "/me"`, "check = \"/me\"\nheaders = { X-Forwarded-Host = \"x\" }"},
		{`check = "/me"`, "check = \"/me\"\nheaders = { accept = \"x\" }"},
		{`, scope = true`, ``}, {`scope = true`, `scoep = true`}, {`type = "id", scope`, `type = "string", scope`}, {`version = 1`, `version = 0`},
		{`method = "GET"`, `method = "POST"`}, {`effect = "read"`, `effect = "write"`}, {`effect = "read"`, `effect = "none"`},
		{`in = "query"`, `in = "header"`}, {`in = "query"`, `in = "body"`}, {`in = "query"`, `in = "path"`}, {`type = "string"`, `type = "json"`},
		{`"owner.name"]`, `"owner.name", "owner"]`}, {`"owner.name"]`, `"owner.name", "id.x"]`}, {`"owner.name"]`, `"id"]`}, {`["id", "owner.name"]`, `[]`},
		{`provider = "p"`, `provider = "q"`}, {`[actions."p.thing.get"]`, `[actions."q.thing.get"]`},
	} {
		if strings.Count(good, tc[0]) == 0 {
			t.Fatalf("%q is not in the catalog", tc[0])
		}
		if _, err := Parse([]byte(strings.Replace(good+more, tc[0], tc[1], 1))); err == nil {
			t.Errorf("%s: loaded", tc[1])
		}
	}
}

// Grants name an action's version and stop working when it changes. If this
// fails, what an action sends or returns changed: raise its version, then
// its digest here.
func TestVersions(t *testing.T) {
	c := builtin(t)
	want := map[string]string{}
	for _, name := range c.Names() {
		a, p := *c.Action(name), *c.Providers[c.Action(name).Provider]
		// Everything but the words for people. What is added to a
		// description later is covered from the start.
		a.Title, a.Description, a.Params = "", "", maps.Clone(a.Params)
		for name, param := range a.Params {
			param.Description = ""
			a.Params[name] = param
		}
		b, err := json.Marshal([]any{a, p.Origin, p.Auth, p.Headers})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		want[name] = hex.EncodeToString(sum[:6])
	}
	got, _ := json.MarshalIndent(want, "", "  ")
	const golden = `{
  "github.issues.comment": "315fcedb50e7",
  "github.issues.comments": "f8b5f44ca9b8",
  "github.issues.create": "33e36184985d",
  "github.issues.get": "34485286b2d9",
  "github.issues.list": "6a39288ed258",
  "github.pulls.files": "1a7561328f9a",
  "github.pulls.get": "9e1b1ae0d27f",
  "github.runs.list": "6907ad910828"
}`
	if string(got) != golden {
		t.Errorf("digests:\n%s", got)
	}
}

func FuzzBind(f *testing.F) {
	c, err := Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Add("github.issues.get", `{"repository":"123","number":1}`)
	f.Add("github.issues.list", `{"repository":"1","labels":"../&#?%2f","state":"all","page":2}`)
	f.Add("github.issues.comment", `{"repository":"9","number":1,"body":"x"}`)
	f.Fuzz(func(t *testing.T, name, raw string) {
		a := c.Action(name)
		if a == nil {
			return
		}
		p, err := a.Bind([]byte(raw))
		if err != nil {
			return
		}
		path, query, _ := a.request(p)
		u, err := url.Parse("https://api.github.com" + path + "?" + query)
		if err != nil || u.Host != "api.github.com" || u.User != nil || u.Fragment != "" || u.EscapedPath() != path || u.Path != path {
			t.Fatalf("%s: %v %v", path, u, err)
		}
		want := strings.Split(a.Path, "/")
		got := strings.Split(path, "/")
		if len(want) != len(got) || got[2] != p["repository"] {
			t.Fatalf("%s is not %s", path, a.Path)
		}
		for i := range want {
			if _, param := placeholder(want[i]); !param && want[i] != got[i] || got[i] == ".." {
				t.Fatalf("%s is not %s", path, a.Path)
			}
		}
		again, err := a.Bind(p.Canonical())
		if err != nil || string(again.Canonical()) != string(p.Canonical()) {
			t.Fatalf("not canonical: %s %s %v", p.Canonical(), again.Canonical(), err)
		}
	})
}
