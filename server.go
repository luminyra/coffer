// Package coffer manages encrypted GitHub credentials with live Ward checks.
package coffer

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"time"
	"uuid"

	"github.com/luminyra/cask"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/trans"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
	"github.com/luminyra/writ"
)

//go:embed migrations/*.sql
var migrations embed.FS

type Server struct {
	db          *cask.DB
	ward        *authz.Client
	keys        *safe.Keyring
	digestKey   []byte
	audit       *wake.Recorder
	github      *http.Client
	credentials credentials
	cmd         commands
}

// New creates or updates the schema and returns the server. layers wrap
// every command, outermost first, outside coffer's own log, validation
// and transaction layers: otelwrit's middleware, for one.
func New(ctx context.Context, db *cask.DB, ward *authz.Client, keys *safe.Keyring, digestKey []byte, layers ...writ.Layer) (*Server, error) {
	if db == nil || ward == nil || keys == nil || len(digestKey) != 32 {
		return nil, coffersdk.ErrInvalid
	}
	schema, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	if err := db.Migrate(ctx, schema); err != nil {
		return nil, err
	}
	store, err := wake.NewSQL(db, wake.SQLConfig{})
	if err != nil {
		return nil, err
	}
	if err := store.CreateTables(ctx); err != nil {
		return nil, err
	}
	audit, err := wake.New(store, wake.Options{})
	if err != nil {
		return nil, err
	}
	gh := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	s := &Server{db: db, ward: ward, keys: keys, digestKey: append([]byte(nil), digestKey...), audit: audit, github: gh,
		credentials: credentials{db, keys}}
	s.buildCommands(layers)
	return s, nil
}

// Handler serves the credential API. Errors are application/problem+json
// responses whose status codes the [sdk] client maps back to its errors; a
// panic in a handler becomes a 500 problem.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	h := trans.HandlerFunc(s.serve)
	for _, pattern := range []string{
		"POST /v1/credentials",
		"GET /v1/credentials/{id}",
		"GET /v1/credentials/{id}/audit",
		"POST /v1/credentials/{id}/versions",
		"POST /v1/credentials/{id}/activate",
		"POST /v1/credentials/{id}/disable",
		"POST /v1/credentials/{id}/approve",
		"POST /v1/credentials/{id}/invoke",
		"GET /v1/operations/{id}",
		"POST /v1/credentials/{id}/recover",
		"GET /v1/credentials/{id}/unresolved",
		"POST /v1/credentials/{id}/resolve",
	} {
		mux.Handle(pattern, h)
	}
	return trans.Chain(mux, trans.Recover(nil))
}

func read(r *http.Request, input any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(input) != nil || dec.Decode(new(any)) != io.EOF {
		return coffersdk.ErrInvalid
	}
	return nil
}

var requestKey = regexp.MustCompile("^[a-zA-Z0-9_-]{1,100}$")

func (s *Server) serve(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 32768)
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return statusError{http.StatusUnauthorized, nil}
	}
	if id := r.PathValue("id"); id != "" {
		u, err := uuid.Parse(id)
		if err != nil || u.String() != id {
			return statusError{http.StatusBadRequest, err}
		}
	}
	result, err := s.handle(r, token)
	if err != nil {
		return statusError{statusOf(err), err}
	}
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(result)
}

// statusOf returns the HTTP status of a failed request, the contract the
// sdk client reads.
func statusOf(err error) int {
	switch {
	case errors.Is(err, coffersdk.ErrDenied), errors.Is(err, authz.ErrDenied), errors.Is(err, sql.ErrNoRows):
		return http.StatusForbidden
	case errors.Is(err, coffersdk.ErrInvalid), errors.Is(err, authz.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, coffersdk.ErrApproval):
		return http.StatusPreconditionRequired
	case errors.Is(err, coffersdk.ErrConflict), errors.Is(err, writ.ErrConflict):
		return http.StatusConflict
	case errors.Is(err, authz.ErrRateLimited):
		return http.StatusTooManyRequests
	default:
		return http.StatusServiceUnavailable
	}
}

// statusError gives err the public form of its status: the status text and
// the canonical code, nothing of err itself, which stays in the chain for
// the log.
type statusError struct {
	status int
	err    error
}

func (e statusError) Error() string {
	if e.err == nil {
		return http.StatusText(e.status)
	}
	return http.StatusText(e.status) + ": " + e.err.Error()
}

func (e statusError) Unwrap() error { return e.err }

func (e statusError) Problem() *trans.Problem {
	code := map[int]trans.Code{
		http.StatusBadRequest:           trans.InvalidArgument,
		http.StatusUnauthorized:         trans.Unauthenticated,
		http.StatusForbidden:            trans.PermissionDenied,
		http.StatusConflict:             trans.Aborted,
		http.StatusPreconditionRequired: trans.FailedPrecondition,
		http.StatusTooManyRequests:      trans.ResourceExhausted,
	}[e.status]
	if code == trans.OK {
		code = trans.Unavailable
	}
	return &trans.Problem{Status: e.status, Code: code, Message: http.StatusText(e.status)}
}

func tenant(a authz.Actor) string {
	if a.Org != "" {
		return a.App + "/org/" + a.Org
	}
	return a.App + "/user/" + a.User
}

func (s *Server) handle(r *http.Request, token string) (any, error) {
	ctx, id, key := r.Context(), r.PathValue("id"), r.Header.Get("Idempotency-Key")
	if r.Pattern == "POST /v1/credentials/{id}/recover" || r.Pattern == "POST /v1/credentials/{id}/invoke" || r.Pattern == "POST /v1/credentials/{id}/approve" {
		var input coffersdk.Invocation
		if !requestKey.MatchString(key) || read(r, &input) != nil {
			return nil, coffersdk.ErrInvalid
		}
		if strings.HasSuffix(r.Pattern, "/approve") {
			return s.approve(ctx, token, id, key, input)
		}
		if strings.HasSuffix(r.Pattern, "/recover") {
			return s.recoverOperation(ctx, token, id, key, input)
		}
		return s.invoke(ctx, token, id, key, input)
	}
	if r.Pattern == "GET /v1/operations/{id}" {
		return s.operation(ctx, token, id)
	}
	a, err := s.ward.Current(ctx, token)
	if err != nil {
		return nil, err
	}
	if !a.Manager {
		return nil, coffersdk.ErrDenied
	}
	if id == "" {
		var input coffersdk.Registration
		if read(r, &input) != nil {
			return nil, coffersdk.ErrInvalid
		}
		return s.cmd.register.Handle(ctx, registerCredential{Actor: a, Key: key, Secret: input.Secret})
	}
	if strings.HasSuffix(r.Pattern, "/resolve") {
		var in coffersdk.Review
		if read(r, &in) != nil {
			return nil, coffersdk.ErrInvalid
		}
		return s.cmd.resolve.Handle(ctx, resolveOperation{Actor: a, ID: id, Review: in})
	}
	if r.Method == "GET" {
		var m coffersdk.Metadata
		err := s.db.Pool().QueryRowContext(ctx, "SELECT id::text,current_version,disabled_at IS NULL FROM credentials WHERE id=$1 AND tenant=$2", id, tenant(a)).Scan(&m.ID, &m.Version, &m.Active)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(r.Pattern, "/unresolved") {
			return s.unresolved(ctx, tenant(a), id)
		}
		if strings.HasSuffix(r.Pattern, "/audit") {
			return s.audit.Query(ctx, wake.Query{Stream: tenant(a), ResourceID: id, Cursor: r.URL.Query().Get("cursor")})
		}
		return m, nil
	}
	switch r.Pattern[strings.LastIndex(r.Pattern, "/")+1:] {
	case "versions":
		var in coffersdk.Rotation
		if read(r, &in) != nil {
			return nil, coffersdk.ErrInvalid
		}
		return s.cmd.rotate.Handle(ctx, rotateCredential{Actor: a, ID: id, Rotation: in})
	case "activate":
		var in coffersdk.Activation
		if read(r, &in) != nil {
			return nil, coffersdk.ErrInvalid
		}
		return s.cmd.activate.Handle(ctx, activateCredential{Actor: a, ID: id, Activation: in})
	}
	return s.cmd.disable.Handle(ctx, disableCredential{Actor: a, ID: id})
}

func validSecret(value string) bool {
	if len(value) == 0 || len(value) > 8192 {
		return false
	}
	for _, c := range value {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}
