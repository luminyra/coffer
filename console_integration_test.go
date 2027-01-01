//go:build integration

package coffer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/wake"
)

const viaMCP = "mcp deck-mcp (an-assistant)"

// console sends a JSON-RPC request to the console's MCP endpoint, as deck-mcp
// does.
func (w *world) console(who, method, params string) (int, string) {
	w.t.Helper()
	status, _, text := w.request("POST", "/console/mcp", who, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`,
		"Accept", "application/json, text/event-stream", "MCP-Protocol-Version", "2025-11-25", "User-Agent", "deck-mcp (an-assistant)")
	return status, text
}

// manage calls a tool of the console. refusal is a part of the error that it
// has to fail with, or empty.
func (w *world) manage(who, name string, args map[string]any, refusal string) map[string]any {
	w.t.Helper()
	params := must(json.Marshal(map[string]any{"name": name, "arguments": args}))(w.t)
	status, text := w.console(who, "tools/call", string(params))
	var out mcpAnswer
	if err := json.Unmarshal([]byte(text), &out); err != nil || status != 200 || out.Error != nil || len(out.Result.Content) == 0 {
		w.t.Fatalf("%s: %d %s", name, status, text)
	}
	if out.Result.IsError != (refusal != "") || refusal != "" && !strings.Contains(out.Result.Content[0].Text, refusal) {
		w.t.Fatalf("%s: want refusal %q: %s", name, refusal, text)
	}
	return out.Result.StructuredContent
}

// An AI that signed in as a manager does what the manager may, and the audit
// names the manager and says that it was an AI.
func TestConsoleMCP(t *testing.T) {
	var logs bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	// Without /mcp, which is for agents and a setting of its own.
	w, ctx := newWorld(t), t.Context()

	called := map[string]bool{}
	tool := func(who, name string, args map[string]any, refusal string) map[string]any {
		t.Helper()
		out := w.manage(who, name, args, refusal)
		called[name] = called[name] || refusal == ""
		return out
	}
	items := func(page map[string]any) []any { t.Helper(); return page["items"].([]any) }

	if me := tool("alice", "get_me", nil, ""); me["id"] != "alice" || me["organization_id"] != "org" || me["manager"] != true {
		t.Error(me)
	}
	status, text := w.console("alice", "tools/call", `{"name":"list_providers","arguments":{}}`)
	if called["list_providers"] = true; status != 200 || !strings.Contains(text, "github.issues.comment") {
		t.Error(status, text)
	}

	// A credential, once under its key.
	registration := map[string]any{"name": "main", "provider": "github", "kind": "token", "secret": secret, "idempotency_key": "reg"}
	id := tool("alice", "register_credential", registration, "")["id"].(string)
	if again := tool("alice", "register_credential", registration, ""); again["id"] != id {
		t.Error("registered twice")
	}
	registration["name"] = "other"
	tool("alice", "register_credential", registration, "used for something else")
	delete(registration, "idempotency_key")
	tool("alice", "register_credential", registration, "idempotency_key")
	one := map[string]any{"id": id}
	if got := tool("bob", "list_credentials", map[string]any{"limit": 1}, ""); len(items(got)) != 1 {
		t.Error(got)
	}
	if got := tool("bob", "stage_credential_version", map[string]any{"id": id, "expected_version": 1, "secret": newSecret}, ""); got["candidate"] != 2.0 {
		t.Error(got)
	}
	if got := tool("bob", "test_credential", map[string]any{"id": id, "version": 2}, ""); got["ok"] != true {
		t.Error(got)
	}
	tool("bob", "activate_credential_version", map[string]any{"id": id, "expected_version": 2, "candidate": 2}, "409")
	tool("bob", "activate_credential_version", map[string]any{"id": id, "expected_version": 1, "candidate": 2}, "")
	tool("bob", "destroy_credential_version", map[string]any{"id": id, "version": 2}, "409")
	tool("bob", "destroy_credential_version", map[string]any{"id": id, "version": 1}, "")
	if got := tool("bob", "get_credential", one, ""); got["version"] != 2.0 || len(got["versions"].([]any)) != 2 {
		t.Error(got)
	}
	// To a manager of another organization it does not exist.
	tool("mallory", "get_credential", one, "403")

	// A grant, and what an agent asks for under it.
	request := map[string]any{"subject": "robot", "credential_id": id, "action": "github.issues.comment", "constraints": map[string]any{"repository": []string{"acme/site"}},
		"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339), "idempotency_key": "grant"}
	g := tool("alice", "create_grant", request, "")
	if g["approval"] != true || !strings.Contains(fmt.Sprint(g["constraints"]), "123") {
		t.Error(g)
	}
	if got := tool("alice", "list_grants", map[string]any{"subject": "robot", "credential_id": id}, ""); len(items(got)) != 1 {
		t.Error(got)
	}
	first, second := must(w.c.Invoke(ctx, "robot", "k1", comment))(t), must(w.c.Invoke(ctx, "robot", "k2", comment))(t)
	if got := tool("bob", "list_approvals", nil, ""); len(items(got)) != 2 {
		t.Error(got)
	}
	seen := tool("bob", "get_invocation", map[string]any{"id": first.ID}, "")
	digest := seen["approval"].(map[string]any)["digest"]
	tool("bob", "approve_invocation", map[string]any{"id": first.ID, "digest": strings.Repeat("0", 64)}, "digest")
	if got := tool("bob", "approve_invocation", map[string]any{"id": first.ID, "digest": digest}, ""); got["state"] != "approved" {
		t.Error(got)
	}
	if got := tool("bob", "deny_invocation", map[string]any{"id": second.ID, "reason": "not now"}, ""); got["state"] != "denied" || got["reason"] != "not now" {
		t.Error(got)
	}
	w.github.set(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(502) })
	if got := must(w.c.Invoke(ctx, "robot", "k1", comment))(t); got.State != coffersdk.StateUnknown {
		t.Fatalf("%+v", got)
	}
	if got := tool("bob", "list_invocations", map[string]any{"state": "unknown", "reviewed": false}, ""); len(items(got)) != 1 {
		t.Error(got)
	}
	tool("bob", "review_invocation", map[string]any{"id": first.ID, "finding": "absent", "evidence_ref": "incident-1"}, "")
	tool("alice", "revoke_grant", map[string]any{"id": g["id"]}, "")
	if got := tool("alice", "disable_credential", one, ""); got["active"] != false {
		t.Error(got)
	}

	// The audit has each change with the manager and the client, and what the
	// agent and the console did without.
	must(w.c.Register(ctx, "alice", "by-hand", coffersdk.Registration{Name: "by-hand", Provider: "github", Kind: "token", Secret: secret}))(t)
	if got := tool("bob", "list_audit_events", map[string]any{"action": "credential.activate"}, ""); len(got["events"].([]any)) != 1 ||
		got["events"].([]any)[0].(map[string]any)["client"].(map[string]any)["user_agent"] != viaMCP {
		t.Error(got)
	}
	changes := map[string]string{"credential.register": "alice", "credential.versions": "bob", "credential.test": "bob", "credential.activate": "bob", "credential.destroy": "bob",
		"credential.resolve": "alice", "grant.create": "alice", "invocation.approve": "bob", "invocation.deny": "bob", "invocation.review": "bob", "grant.revoke": "alice", "credential.disable": "alice"}
	found := map[string]bool{}
	for _, e := range must(w.audit.Query(ctx, wake.Query{Stream: orgTenant, Limit: 1000}))(t).Events {
		want := ""
		if changes[e.Action] != "" && e.RequestID != "by-hand" {
			want, found[e.Action] = viaMCP, true
			if e.Actor != wake.UserActor(changes[e.Action]) {
				t.Errorf("%s by %+v", e.Action, e.Actor)
			}
		}
		if e.Client.UserAgent != want {
			t.Errorf("%s by %s: client %q, want %q", e.Action, e.Actor.ID, e.Client.UserAgent, want)
		}
	}
	if len(found) != len(changes) {
		t.Errorf("audited %v of %v", found, changes)
	}
	if _, err := w.VerifyAudit(ctx); err != nil {
		t.Error(err)
	}

	// Each tool is declared, and was called above.
	var list struct {
		Result struct {
			Tools []struct {
				Name        string
				Annotations struct {
					ReadOnly    *bool `json:"readOnlyHint"`
					Destructive bool  `json:"destructiveHint"`
				}
			}
		}
	}
	status, text = w.console("alice", "tools/list", `{}`)
	if err := json.Unmarshal([]byte(text), &list); err != nil || status != 200 || len(list.Result.Tools) != 20 {
		t.Fatalf("%d %v: %d tools", status, err, len(list.Result.Tools))
	}
	destroys := map[string]bool{"disable_credential": true, "destroy_credential_version": true, "revoke_grant": true}
	for _, tool := range list.Result.Tools {
		if !called[tool.Name] || tool.Annotations.ReadOnly == nil || tool.Annotations.Destructive != destroys[tool.Name] {
			t.Errorf("%+v, called %v", tool, called[tool.Name])
		}
	}
	for _, sent := range []string{secret, newSecret, "not now", "hello"} {
		if strings.Contains(logs.String(), sent) {
			t.Errorf("the log has %q", sent)
		}
	}
}

// Whoever the console refuses is refused before anything is listed.
func TestConsoleMCPRefuses(t *testing.T) {
	w := newWorld(t, withMCP)
	for who, want := range map[string]int{"": 401, "nobody": 403, "carol": 403, "robot": 403, "both": 403, "orphan": 403} {
		for _, method := range []string{"initialize", "tools/list", "tools/call"} {
			if status, text := w.console(who, method, `{"name":"get_me"}`); status != want || strings.Contains(text, "jsonrpc") {
				t.Errorf("%q, %s: %d %s", who, method, status, text)
			}
		}
	}
	w.people.down = true
	if status, text := w.console("alice", "tools/list", `{}`); status != 503 {
		t.Errorf("without ward: %d %s", status, text)
	}
}
