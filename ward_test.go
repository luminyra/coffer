package coffer

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/luminyra/ward/authz"
)

// A ward that looks nobody up is no refusal of the caller: they get a 503,
// and whoever runs coffer finds the setting in its log.
func TestWardDisabled(t *testing.T) {
	ward := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"status":404,"code":"NOT_FOUND","details":[{"reason":"` + authz.ReasonDisabled + `"}]}`))
	}))
	defer ward.Close()
	client, err := authz.NewClient(ward.URL)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(before)

	r := httptest.NewRequest(http.MethodPost, "/v1/invocations", nil)
	r.Header.Set("Authorization", "Bearer the-token")
	w := httptest.NewRecorder()
	(&Server{identity: client}).serve(nil, false).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "authz") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if got := logs.String(); !strings.Contains(got, "authz.enabled") || strings.Contains(got, "the-token") {
		t.Errorf("logs: %s", got)
	}
}
