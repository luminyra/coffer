package app

import (
	"errors"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luminyra/coffer/event"
	"github.com/luminyra/hail"
	"github.com/luminyra/seal/safe"
)

const whsecTest = "whsec_dGVzdC1vbmx5LXNlY3JldC1vZi1jb2ZmZXI="

func load(t *testing.T, file string, vars map[string]string) (Config, error) {
	t.Helper()
	key := safe.GenerateKey()
	all := map[string]string{"COFFER_DATABASE_URL": "postgres://db/coffer", "COFFER_WARD_ORIGIN": "https://ward.example", "COFFER_KEYS": "1:" + key, "COFFER_DIGEST_KEY": key}
	maps.Copy(all, vars)
	path := filepath.Join(t.TempDir(), "coffer.toml")
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load([]string{"-config", path}, env(all), io.Discard)
}

func TestEventsAreOffByDefault(t *testing.T) {
	cfg, err := load(t, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Events.Enabled || cfg.Ward.Events.Enabled || cfg.Ward.Webhook.configured() || len(cfg.endpoints()) != 0 ||
		cfg.Events.Stream != "COFFER_EVENTS" || cfg.Events.SubjectPrefix != event.DefaultSubjectPrefix {
		t.Errorf("%+v", cfg)
	}
}

func TestAppWebhooks(t *testing.T) {
	cfg, err := load(t, `
[[apps]]
id = "app"
webhook = { enabled = true, url = "https://app.example/hooks/coffer", secrets = ["`+whsecTest+`"], types = ["approval.requested"] }

[[apps]]
id = "later"
webhook = { url = "not checked", secrets = ["nope"], types = ["x"] }
`, nil)
	if err != nil {
		t.Fatal(err)
	}
	eps := cfg.endpoints()
	ep, ok := eps["app"]
	if len(eps) != 1 || !ok || ep.URL != "https://app.example/hooks/coffer" || len(ep.Secrets) != 1 || !ep.Accepts("approval.requested") || ep.Accepts("approval.denied") {
		t.Errorf("%+v", eps)
	}
	hook := func(s string) string { return "[[apps]]\nid = \"app\"\nwebhook = { enabled = true, " + s + " }\n" }
	good := `secrets = ["` + whsecTest + `"], `
	for name, c := range map[string]struct{ file, want string }{
		"no URL":           {hook(good + `url = ""`), "url"},
		"another scheme":   {hook(good + `url = "ftp://app.example"`), "url"},
		"no secret":        {hook(`url = "https://app.example"`), "secrets"},
		"a bad secret":     {hook(`url = "https://app.example", secrets = ["hunter2"]`), "secrets"},
		"an unknown type":  {hook(good + `url = "https://app.example", types = ["grant.*"]`), "types"},
		"no id":            {"[[apps]]\nwebhook = { enabled = false }\n", "apps"},
		"twice":            {"[[apps]]\nid = \"a\"\n[[apps]]\nid = \"a\"\n", "apps"},
		"not an app ID":    {"[[apps]]\nid = \"a/b\"\n", "apps"},
		"a wide subject":   {"[events]\nenabled = true\nsubject_prefix = \"coffer.>\"\n", "events.subject_prefix"},
		"no stream":        {"[events]\nenabled = true\nstream = \"\"\n", "events.stream"},
		"a NATS host":      {"[events]\nenabled = true\nnats = { url = \"nats\" }\n", "events.nats.url"},
		"ward's NATS host": {"[ward.events]\nenabled = true\nnats = { url = \"nats\" }\n", "ward.events.nats.url"},
		"no NATS":          {"[events]\nenabled = true\nnats = { url = \"\" }\n", "events.nats.url"},
		"no concurrency":   {"[events]\nenabled = true\nconcurrency = 0\n", "events.concurrency"},
		"no lifetime":      {"[webhooks]\nlifetime = \"0s\"\n", "webhooks.lifetime"},
		"ward without URL": {"[ward.events]\nenabled = true\nnats = { url = \"\" }\n", "ward.events.nats.url"},
		"ward's secret":    {"[ward.webhook]\nsecrets = [\"hunter2\"]\n", "ward.webhook.secrets"},
		"a taken path":     {"[ward.webhook]\nsecrets = [\"" + whsecTest + "\"]\npath = \"/metrics\"\n", "ward.webhook.path"},
	} {
		_, err := load(t, c.file, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := hail.ParseSecret(whsecTest); err != nil {
		t.Fatal(err)
	}
}

func TestRedactNATS(t *testing.T) {
	const urls = "nats://user:hunter2@a:4222, nats://t0ken@b:4222"
	err := redactNATS("events", errors.New("dial nats://user:hunter2@a:4222: user:hunter2, hunter2 and t0ken refused"), urls)
	if s := err.Error(); strings.Contains(s, "hunter2") || strings.Contains(s, "t0ken") || !strings.HasPrefix(s, "events: dial ") {
		t.Error(s)
	}
}
