//go:build integration

package coffer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	coffersdk "github.com/luminyra/coffer/sdk/go"
)

func withMCP(o *Options) { o.MCP = &MCPOptions{Version: "test"} }

type mcpAnswer struct {
	Result struct {
		Tools []struct {
			Name        string
			InputSchema struct {
				Required   []string
				Properties map[string]any
			}
			Annotations map[string]any
		}
		Content           []struct{ Text string }
		StructuredContent map[string]any
		IsError           bool
	}
	Error *struct {
		Code    int
		Message string
	}
}

func (w *world) mcpCall(who, method, params string) mcpAnswer {
	w.t.Helper()
	status, _, text := w.request("POST", "/mcp", who, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`,
		"Accept", "application/json, text/event-stream", "MCP-Protocol-Version", "2025-11-25")
	var out mcpAnswer
	if err := json.Unmarshal([]byte(text), &out); err != nil || status != 200 {
		w.t.Fatalf("%s: %d %s", method, status, text)
	}
	return out
}

func (w *world) tool(who, name, args string) mcpAnswer {
	w.t.Helper()
	return w.mcpCall(who, "tools/call", fmt.Sprintf(`{"name":%q,"arguments":%s}`, name, args))
}

func TestMCP(t *testing.T) {
	w, ctx := newWorld(t, withMCP), t.Context()
	c := w.register("alice", "main")
	w.grant("alice", "robot", c, "github.issues.list")
	g := w.grant("alice", "robot", c, "github.issues.comment")

	tools := w.mcpCall("robot", "tools/list", `{}`).Result.Tools
	if len(tools) != 2 || tools[0].Name != "github_issues_comment" || tools[1].Name != "github_issues_list" {
		t.Fatalf("%+v", tools)
	}
	if !slices.Contains(tools[0].InputSchema.Required, "request_id") || slices.Contains(tools[1].InputSchema.Required, "request_id") ||
		tools[0].Annotations["readOnlyHint"] != false || tools[1].Annotations["readOnlyHint"] != true {
		t.Errorf("%+v", tools)
	}
	if other := w.mcpCall("robot2", "tools/list", `{}`).Result.Tools; len(other) != 0 {
		t.Errorf("%+v", other)
	}

	read := w.tool("robot", "github_issues_list", `{"repository":"123"}`).Result
	if read.IsError || read.StructuredContent["state"] != "success" || !strings.Contains(read.Content[0].Text, `"title":"first"`) {
		t.Errorf("%+v", read)
	}
	args := `{"repository":"123","number":7,"body":"hello","request_id":"r1"}`
	wait := w.tool("robot", "github_issues_comment", args).Result
	if wait.IsError || wait.StructuredContent["state"] != "waiting" || !strings.HasPrefix(fmt.Sprint(wait.StructuredContent["approval_url"]), "https://coffer.example/#/coffer/approvals/") {
		t.Errorf("%+v", wait)
	}
	if sent := w.github.sent(); len(sent) != 1 {
		t.Error(sent)
	}
	i := must(w.c.Approvals(ctx, "bob", coffersdk.Paging{}))(t).Items[0]
	must(w.c.Approve(ctx, "bob", i.ID, i.Approval.Digest))(t)
	for range 2 {
		if done := w.tool("robot", "github_issues_comment", args).Result; done.IsError || done.StructuredContent["state"] != "success" {
			t.Errorf("%+v", done)
		}
	}
	if sent := w.github.sent(); len(sent) != 1 {
		t.Error(sent)
	}
	for _, tc := range []struct{ args, want string }{
		{`{"repository":"123","number":7,"body":"hello"}`, "request ID"},
		{`{"repository":"123","number":8,"body":"hello","request_id":"r1"}`, "used for something else"},
		{`{"repository":"123","number":"x","body":"hello","request_id":"r2"}`, "number"},
		{`{"repository":"123","number":7,"body":"hello","request_id":"r2","header":"x"}`, "not a parameter"},
		{`{"repository":"124","number":7,"body":"hello","request_id":"r2"}`, "no grant"},
	} {
		if out := w.tool("robot", "github_issues_comment", tc.args); !out.Result.IsError || !strings.Contains(out.Result.Content[0].Text, tc.want) {
			t.Errorf("%s: %+v", tc.args, out)
		}
	}
	if sent := w.github.sent(); len(sent) != 0 {
		t.Error(sent)
	}

	// Not granted, revoked and invented tools are all the same.
	must(w.c.Revoke(ctx, "alice", g.ID))(t)
	before := len(w.events(orgTenant))
	message := func(name string) string {
		out := w.tool("robot", name, `{}`)
		if out.Error == nil {
			t.Fatalf("%s: %+v", name, out)
		}
		return strings.ReplaceAll(out.Error.Message, name, "x")
	}
	if a, b, c := message("github_issues_comment"), message("github_pulls_get"), message("github_nothing"); a != b || b != c {
		t.Error(a, b, c)
	}
	if e := w.events(orgTenant)[before:]; len(e) != 3 || e[0] != "robot invocation.submit denied no_grant" {
		t.Error(e)
	}
}

func TestMCPRefuses(t *testing.T) {
	w := newWorld(t, withMCP)
	w.grant("alice", "robot", w.register("alice", "main"), "github.issues.list")
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	for who, want := range map[string]int{"": 401, "nobody": 403, "alice": 403, "carol": 403, "orphan": 403} {
		if status, header, text := w.request("POST", "/mcp", who, body); status != want || want == 401 && header.Get("WWW-Authenticate") == "" {
			t.Errorf("%q: %d %s", who, status, text)
		}
	}
	if status, _, _ := w.request("POST", "/mcp", "robot", body, "Origin", "https://evil.example"); status != 403 {
		t.Errorf("a foreign origin: %d", status)
	}
	r, _ := http.NewRequestWithContext(t.Context(), "POST", w.url+"/mcp", strings.NewReader(body))
	r.Host = "evil.example"
	r.Header.Set("Authorization", "Bearer robot")
	r.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Errorf("a rebound host: %d", res.StatusCode)
	}
	off := newWorld(t)
	if status, _, _ := off.request("POST", "/mcp", "robot", body); status != 404 {
		t.Errorf("MCP is on by default: %d", status)
	}
}
