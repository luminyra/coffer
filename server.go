// Package coffer manages encrypted GitHub credentials with live Ward checks.
package coffer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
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
)

//go:embed migrations/*.sql
var migrations embed.FS

type Server struct {
	db        *cask.DB
	ward      *authz.Client
	keys      *safe.Keyring
	digestKey []byte
	audit     *wake.Recorder
	github    *http.Client
}

func New(ctx context.Context, db *cask.DB, ward *authz.Client, keys *safe.Keyring, digestKey []byte) (*Server, error) {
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
	return &Server{db, ward, keys, append([]byte(nil), digestKey...), audit, gh}, nil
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
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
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
	case errors.Is(err, coffersdk.ErrConflict):
		return http.StatusConflict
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
		if !requestKey.MatchString(key) || read(r, &input) != nil || !validSecret(input.Secret) {
			return nil, coffersdk.ErrInvalid
		}
		return s.register(ctx, a, key, input.Secret)
	}
	if strings.HasSuffix(r.Pattern, "/resolve") {
		var in coffersdk.Review
		if read(r, &in) != nil {
			return nil, coffersdk.ErrInvalid
		}
		return struct{}{}, s.resolve(ctx, a, id, in)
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
	return s.change(r, a, id)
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

func associatedData(owner, id string, version int64) string {
	data, _ := json.Marshal([]any{"coffer/github/v1", owner, id, version})
	return string(data)
}

func (s *Server) register(ctx context.Context, a authz.Actor, key, secret string) (m coffersdk.Metadata, err error) {
	owner := tenant(a)
	mac := hmac.New(sha256.New, s.digestKey)
	mac.Write([]byte(owner + "\x00" + a.User + "\x00" + key + "\x00" + secret))
	fingerprint := mac.Sum(nil)
	err = s.db.Tx(ctx, func(ctx context.Context) error {
		tx := s.db.TxOf(ctx)
		id := uuid.NewV7().String()
		result, err := tx.ExecContext(ctx, `INSERT INTO credentials(id,tenant,creator,registration_id,fingerprint)
  VALUES ($1,$2,$3,$4,$5) ON CONFLICT (tenant,creator,registration_id) DO NOTHING`, id, owner, a.User, key, fingerprint)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			var stored []byte
			err = tx.QueryRowContext(ctx, "SELECT id::text,current_version,disabled_at IS NULL,fingerprint FROM credentials WHERE tenant=$1 AND creator=$2 AND registration_id=$3", owner, a.User, key).Scan(&m.ID, &m.Version, &m.Active, &stored)
			if err != nil {
				return err
			}
			if !hmac.Equal(stored, fingerprint) {
				return coffersdk.ErrConflict
			}
			return nil
		}
		m = coffersdk.Metadata{ID: id, Active: true, Version: 1}
		if err := s.insert(ctx, owner, id, 1, secret); err != nil {
			return err
		}
		return s.record(ctx, a, m, "credential.register", key)
	})
	return
}

func (s *Server) insert(ctx context.Context, owner, id string, version int64, secret string) error {
	ciphertext := s.keys.SealStringStrict(secret, associatedData(owner, id, version))
	_, err := s.db.TxOf(ctx).ExecContext(ctx, "INSERT INTO credential_versions(credential,version,ciphertext) VALUES ($1,$2,$3)", id, version, ciphertext)
	return err
}

func (s *Server) record(ctx context.Context, a authz.Actor, m coffersdk.Metadata, action, key string) error {
	_, err := s.audit.Record(ctx, wake.Event{Stream: tenant(a), Actor: wake.UserActor(a.User), Action: action, Resource: wake.Resource{Type: "credential", ID: m.ID}, Outcome: wake.Success, RequestID: key, Attrs: map[string]any{"version": m.Version, "candidate": m.Candidate}})
	return err
}

func (s *Server) change(r *http.Request, a authz.Actor, id string) (m coffersdk.Metadata, err error) {
	var rotation coffersdk.Rotation
	var activation coffersdk.Activation
	action := r.Pattern[strings.LastIndex(r.Pattern, "/")+1:]
	switch action {
	case "versions":
		if read(r, &rotation) != nil || !validSecret(rotation.Secret) {
			return m, coffersdk.ErrInvalid
		}
	case "activate":
		if read(r, &activation) != nil {
			return m, coffersdk.ErrInvalid
		}
	}
	owner := tenant(a)
	err = s.db.Tx(r.Context(), func(ctx context.Context) error {
		tx := s.db.TxOf(ctx)
		m.ID = id
		err := tx.QueryRowContext(ctx, "SELECT current_version,disabled_at IS NULL FROM credentials WHERE id=$1 AND tenant=$2 FOR UPDATE", id, owner).Scan(&m.Version, &m.Active)
		if err != nil {
			return err
		}
		if action == "disable" {
			if !m.Active {
				return nil
			}
			if _, err = tx.ExecContext(ctx, "UPDATE credentials SET disabled_at=now() WHERE id=$1", id); err != nil {
				return err
			}
			m.Active = false
		} else {
			if !m.Active {
				return coffersdk.ErrDenied
			}
			var last int64
			if err = tx.QueryRowContext(ctx, "SELECT max(version) FROM credential_versions WHERE credential=$1", id).Scan(&last); err != nil {
				return err
			}
			if action == "versions" {
				if rotation.Expected != m.Version {
					return coffersdk.ErrConflict
				}
				m.Candidate = last + 1
				if err = s.insert(ctx, owner, id, m.Candidate, rotation.Secret); err != nil {
					return err
				}
			} else {
				if activation.Expected != m.Version || activation.Candidate <= m.Version || activation.Candidate > last {
					return coffersdk.ErrConflict
				}
				var ciphertext string
				if err = tx.QueryRowContext(ctx, "SELECT ciphertext FROM credential_versions WHERE credential=$1 AND version=$2", id, activation.Candidate).Scan(&ciphertext); err != nil {
					return err
				}
				if _, err = s.keys.OpenStringStrict(ciphertext, associatedData(owner, id, activation.Candidate)); err != nil {
					return err
				}
				m.Version = activation.Candidate
				if _, err = tx.ExecContext(ctx, "UPDATE credentials SET current_version=$2 WHERE id=$1", id, m.Version); err != nil {
					return err
				}
			}
		}
		return s.record(ctx, a, m, "credential."+action, uuid.NewV7().String())
	})
	return
}
