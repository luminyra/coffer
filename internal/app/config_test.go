package app

import (
	"bytes"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/luminyra/seal/safe"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestLoadKeepsTheEnvironmentNames(t *testing.T) {
	key := safe.GenerateKey()
	lookup := env(map[string]string{
		"COFFER_DATABASE_URL": "postgres://coffer:hunter2@db/coffer",
		"COFFER_WARD_ORIGIN":  "https://ward.example",
		"COFFER_KEYS":         "1:" + key,
		"COFFER_DIGEST_KEY":   key,
		"COFFER_ADDR":         "127.0.0.1:9000",
	})
	cfg, err := Load(nil, lookup, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "127.0.0.1:9000" || cfg.Internal.Addr != "127.0.0.1:8175" || cfg.Database.URL == "" {
		t.Fatalf("unexpected configuration %+v", cfg)
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("config", slog.Any("config", Program(lookup, io.Discard).Redact(cfg)))
	for _, secret := range []string{key, "hunter2"} {
		if strings.Contains(log.String(), secret) {
			t.Fatalf("secret logged: %s", log.String())
		}
	}
}

func TestLoadRejectsInvalidKeys(t *testing.T) {
	_, err := Load(nil, env(map[string]string{
		"COFFER_DATABASE_URL": "postgres://db/coffer",
		"COFFER_WARD_ORIGIN":  "http://ward.example",
		"COFFER_KEYS":         "not-a-key",
		"COFFER_DIGEST_KEY":   "short",
	}), io.Discard)
	for _, field := range []string{"ward_origin", "keys", "digest_key"} {
		if err == nil || !strings.Contains(err.Error(), field) {
			t.Fatalf("error %v does not name %s", err, field)
		}
	}
	if strings.Contains(err.Error(), "not-a-key") {
		t.Fatal("error repeats a secret")
	}
}

func TestLoadReachesWardByName(t *testing.T) {
	key := safe.GenerateKey()
	vars := map[string]string{
		"COFFER_DATABASE_URL": "postgres://db/coffer",
		"COFFER_WARD_ORIGIN":  "disc:///ward-http",
		"COFFER_KEYS":         "1:" + key,
		"COFFER_DIGEST_KEY":   key,
	}
	if _, err := Load(nil, env(vars), io.Discard); err == nil || !strings.Contains(err.Error(), "discovery.enabled") {
		t.Fatalf("disc:/// without discovery: %v", err)
	}
	vars["COFFER_DISCOVERY_ENABLED"] = "true"
	vars["COFFER_DISCOVERY_ADDRESS"] = "coffer:8174"
	cfg, err := Load(nil, env(vars), io.Discard)
	if err != nil || !cfg.Discovery.Enabled {
		t.Fatal(err)
	}
	vars["COFFER_IDENTITY_ENABLED"] = "true"
	if _, err := Load(nil, env(vars), io.Discard); err == nil || !strings.Contains(err.Error(), "identity.cert_file") {
		t.Fatalf("identity without files: %v", err)
	}
}

func TestLoadLimitsAndRetention(t *testing.T) {
	key := safe.GenerateKey()
	vars := map[string]string{"COFFER_DATABASE_URL": "postgres://db/coffer", "COFFER_WARD_ORIGIN": "https://ward.example", "COFFER_KEYS": "1:" + key, "COFFER_DIGEST_KEY": key}
	cfg, err := Load(nil, env(vars), io.Discard)
	if err != nil || cfg.Limits.PerCaller.Rate != 60 || cfg.Limits.PerCredential.Burst != 300 || cfg.Retention.Results != 7*24*time.Hour || cfg.Retention.Params != 90*24*time.Hour || cfg.MCP.Enabled {
		t.Fatalf("%+v %v", cfg, err)
	}
	for name, value := range map[string]string{
		"COFFER_RETENTION_RESULTS": "0s", "COFFER_RETENTION_PARAMS": "1h", "COFFER_LIMITS_PER_CALLER": "0/1m",
		"COFFER_CONSOLE_URL": "javascript:alert(1)",
	} {
		vars[name] = value
		if _, err := Load(nil, env(vars), io.Discard); err == nil {
			t.Errorf("%s=%s was accepted", name, value)
		}
		delete(vars, name)
	}
}

func TestConsoleOrigin(t *testing.T) {
	for _, o := range []string{"https://c.example", "https://c.example:8443", "http://localhost:5173", "http://localhost", "http://127.0.0.1:8080", "http://[::1]:8080", "https://[2001:db8::1]"} {
		if !consoleOrigin(o) {
			t.Error("refused:", o)
		}
	}
	for _, o := range []string{
		"", "*", "null", "c.example", "https://", "https://*.example.com", "https://c.example/", "https://c.example/x", "https://c.example?x", "https://c.example#x", "https://u@c.example", "https://C.example", "HTTPS://c.example",
		"https://c.example:443", "https://c.example:", "http://localhost:80", "http://c.example", "http://10.0.0.1", "http://localhost.example.com", "http://127.0.0.1.example.com",
		"javascript://x", "file://x", "chrome-extension://abc", "ws://localhost", "https://a.example,https://b.example",
	} {
		if consoleOrigin(o) {
			t.Error("accepted:", o)
		}
	}
	key := safe.GenerateKey()
	vars := map[string]string{"COFFER_DATABASE_URL": "postgres://db/coffer", "COFFER_WARD_ORIGIN": "https://ward.example", "COFFER_KEYS": "1:" + key, "COFFER_DIGEST_KEY": key, "COFFER_CORS_ORIGINS": "https://c.example,http://localhost:5173"}
	if cfg, err := Load(nil, env(vars), io.Discard); err != nil || len(cfg.CORSOrigins) != 2 {
		t.Fatal(cfg.CORSOrigins, err)
	}
	vars["COFFER_CORS_ORIGINS"] = "https://c.example,http://c.example"
	if _, err := Load(nil, env(vars), io.Discard); err == nil || !strings.Contains(err.Error(), "cors_origins") {
		t.Fatal(err)
	}
}
