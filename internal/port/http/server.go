package http

import (
	json "encoding/json/v2"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/trans"
	"github.com/luminyra/wake"
)

const (
	// MaxBody holds the longest parameters, such as the text of an issue, with
	// every character escaped.
	MaxBody = 512 << 10
	// MaxToken is far more than a token of ward's takes. Without it, whoever has
	// none could have coffer hold and pass on what they send.
	MaxToken = 8 << 10
)

// Endpoint answers a request of an authenticated caller.
type Endpoint func(r *http.Request, c domain.Caller) (any, error)

// Handler serves coffer's HTTP REST API, the same as tools at ConsolePath, and
// optionally mounts an MCP handler for agents.
type Handler struct {
	svc     *application.Service
	cors    trans.Middleware
	api     http.Handler
	console http.Handler
	mcp     http.Handler
}

// Options configure the HTTP API handler.
type Options struct {
	CORSOrigins []string
	MCP         http.Handler
	// Version is coffer's own, which MCP clients at ConsolePath are told.
	Version string
}

// New validates CORS settings and constructs an HTTP Handler.
func New(svc *application.Service, o Options) (*Handler, error) {
	cors := trans.CORSConfig{
		AllowedOrigins: o.CORSOrigins,
		AllowedMethods: []string{http.MethodGet, http.MethodPost},
		AllowedHeaders: []string{"Authorization", "Content-Type", "Idempotency-Key"},
		MaxAge:         time.Hour,
	}
	if err := cors.Validate(); err != nil {
		return nil, err
	}
	h := &Handler{svc: svc, cors: trans.CORS(cors), mcp: o.MCP}
	mux := http.NewServeMux()
	h.routes(func(pattern string, ep Endpoint, manager bool) { mux.Handle(pattern, h.Serve(ep, manager)) })
	h.api = mux
	var err error
	h.console, err = newConsole(mux, o.Version)
	return h, err
}

// ExtractBearerToken validates and extracts the Authorization Bearer token.
func ExtractBearerToken(r *http.Request) (string, error) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || len(token) > MaxToken {
		return "", domain.ErrUnauthenticated
	}
	return token, nil
}

// Handler returns the http.Handler serving /v1/*, ConsolePath and (when
// configured) /mcp.
func (h *Handler) Handler() http.Handler {
	root := http.NewServeMux()
	root.Handle("/", h.cors(h.api))
	root.Handle(ConsolePath, h.console)
	if h.mcp != nil {
		root.Handle("/mcp", h.mcp)
	}
	return trans.Chain(root, trans.Recover(nil))
}

// routes names every route of the API, and whether it is for managers alone.
func (h *Handler) routes(handle func(pattern string, ep Endpoint, manager bool)) {
	q := h.svc.Queries()
	// For agents. Each checks for itself what its caller may do.
	for pattern, ep := range map[string]Endpoint{
		"GET /v1/me":           func(_ *http.Request, c domain.Caller) (any, error) { return q.WhoAmI(c), nil },
		"GET /v1/actions":      func(r *http.Request, c domain.Caller) (any, error) { return q.Actions(r.Context(), c) },
		"POST /v1/invocations": h.postInvocation,
		"GET /v1/invocations/{id}": func(r *http.Request, c domain.Caller) (any, error) {
			return q.LookInvocation(r.Context(), c, r.PathValue("id"))
		},
	} {
		handle(pattern, ep, false)
	}
	// For managers, which Serve checks before anything else.
	for pattern, ep := range map[string]Endpoint{
		"GET /v1/providers":    func(*http.Request, domain.Caller) (any, error) { return q.Providers(), nil },
		"GET /v1/credentials":  h.getCredentials,
		"POST /v1/credentials": h.postCredential,
		"GET /v1/credentials/{id}": func(r *http.Request, c domain.Caller) (any, error) {
			return q.Credential(r.Context(), c, r.PathValue("id"))
		},
		"POST /v1/credentials/{id}/versions": func(r *http.Request, c domain.Caller) (any, error) {
			in, err := readJSON[coffersdk.Rotation](r)
			if err != nil {
				return nil, err
			}
			return h.svc.Rotate(r.Context(), c, r.PathValue("id"), in)
		},
		"POST /v1/credentials/{id}/activate": func(r *http.Request, c domain.Caller) (any, error) {
			in, err := readJSON[coffersdk.Activation](r)
			if err != nil {
				return nil, err
			}
			return h.svc.Activate(r.Context(), c, r.PathValue("id"), in)
		},
		"POST /v1/credentials/{id}/disable": func(r *http.Request, c domain.Caller) (any, error) {
			return h.svc.Disable(r.Context(), c, r.PathValue("id"))
		},
		"POST /v1/credentials/{id}/test": func(r *http.Request, c domain.Caller) (any, error) {
			in, err := readJSON[coffersdk.CredentialTest](r)
			if err != nil {
				return nil, err
			}
			return h.svc.TestCredential(r.Context(), c, r.PathValue("id"), in)
		},
		"POST /v1/credentials/{id}/versions/{version}/destroy": func(r *http.Request, c domain.Caller) (any, error) {
			version, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
			if err != nil {
				return nil, domain.Refuse(coffersdk.ErrInvalid, "the version is not a number")
			}
			return h.svc.Destroy(r.Context(), c, r.PathValue("id"), version)
		},
		"GET /v1/grants":  h.getGrants,
		"POST /v1/grants": h.postGrant,
		"POST /v1/grants/{id}/revoke": func(r *http.Request, c domain.Caller) (any, error) {
			return h.svc.RevokeGrant(r.Context(), c, r.PathValue("id"))
		},
		"GET /v1/approvals": func(r *http.Request, c domain.Caller) (any, error) {
			p, err := pagingOf(r)
			if err != nil {
				return nil, err
			}
			return q.ListApprovals(r.Context(), c, p)
		},
		"POST /v1/approvals/{id}/approve": func(r *http.Request, c domain.Caller) (any, error) {
			in, err := readJSON[coffersdk.Approve](r)
			if err != nil {
				return nil, err
			}
			return h.svc.Decide(r.Context(), application.DecideInvocation{
				Caller:  c,
				ID:      r.PathValue("id"),
				Approve: true,
				Digest:  in.Digest,
			})
		},
		"POST /v1/approvals/{id}/deny": func(r *http.Request, c domain.Caller) (any, error) {
			in, err := readJSON[coffersdk.Deny](r)
			if err != nil {
				return nil, err
			}
			return h.svc.Decide(r.Context(), application.DecideInvocation{
				Caller: c,
				ID:     r.PathValue("id"),
				Reason: in.Reason,
			})
		},
		"GET /v1/invocations": h.getInvocations,
		"POST /v1/invocations/{id}/resolve": func(r *http.Request, c domain.Caller) (any, error) {
			in, err := readJSON[coffersdk.Review](r)
			if err != nil {
				return nil, err
			}
			return h.svc.Resolve(r.Context(), c, r.PathValue("id"), in)
		},
		"GET /v1/audit": h.getAudit,
	} {
		handle(pattern, ep, true)
	}
}

// Serve authenticates the caller, applies the limit of agents, and turns
// away everyone but managers when manager is set.
func (h *Handler) Serve(ep Endpoint, manager bool) http.Handler {
	return trans.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		r.Body = http.MaxBytesReader(w, r.Body, MaxBody)
		r = labeled(r)
		result, err := h.answer(r, ep, manager)
		if err != nil {
			return StatusError{Status: StatusOf(err), Err: err}
		}
		status := http.StatusOK
		if i, ok := result.(coffersdk.Invocation); ok && r.Pattern == "POST /v1/invocations" && (i.State == coffersdk.StateWaiting || i.State == coffersdk.StatePending) {
			status = http.StatusAccepted
		}
		return trans.WriteJSON(w, status, result)
	})
}

func (h *Handler) answer(r *http.Request, ep Endpoint, manager bool) (any, error) {
	token, err := ExtractBearerToken(r)
	if err != nil {
		return nil, err
	}
	recent := r.Method == http.MethodGet && (manager || r.Pattern == "GET /v1/me")
	c, err := h.svc.Authenticate(r.Context(), token, recent)
	if err != nil {
		return nil, err
	}
	if id := r.PathValue("id"); id != "" {
		if u, err := uuid.Parse(id); err != nil || u.String() != id {
			return nil, domain.Refuse(coffersdk.ErrInvalid, "the ID is not a UUID")
		}
	}
	if manager && !domain.Manages(c.Principal) {
		if r.Method != http.MethodGet {
			_, path, _ := strings.Cut(r.Pattern, " ")
			if err := h.svc.RecordDeniedManage(r.Context(), c, path); err != nil {
				return nil, err
			}
		}
		return nil, coffersdk.ErrDenied
	}
	return ep(r, c)
}

func readJSON[T any](r *http.Request) (T, error) {
	var in T
	if err := json.UnmarshalRead(r.Body, &in, json.RejectUnknownMembers(true)); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return in, domain.Refuse(coffersdk.ErrInvalid, "the request is too large")
		}
		// The error may quote the body, which may hold a secret.
		return in, domain.Refuse(coffersdk.ErrInvalid, "the body is not the JSON object that this request needs")
	}
	return in, nil
}

func (h *Handler) postInvocation(r *http.Request, c domain.Caller) (any, error) {
	in, err := readJSON[coffersdk.Call](r)
	if err != nil {
		return nil, err
	}
	return h.svc.Invoke(r.Context(), c, r.Header.Get("Idempotency-Key"), in)
}

func (h *Handler) getCredentials(r *http.Request, c domain.Caller) (any, error) {
	p, err := pagingOf(r)
	if err != nil {
		return nil, err
	}
	return h.svc.Queries().ListCredentials(r.Context(), c, p)
}

func (h *Handler) postCredential(r *http.Request, c domain.Caller) (any, error) {
	in, err := readJSON[coffersdk.Registration](r)
	if err != nil {
		return nil, err
	}
	return h.svc.Register(r.Context(), c, r.Header.Get("Idempotency-Key"), in)
}

func (h *Handler) getGrants(r *http.Request, c domain.Caller) (any, error) {
	p, err := pagingOf(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	return h.svc.Queries().ListGrants(r.Context(), c, domain.GrantFilter{Subject: q.Get("subject"), Credential: q.Get("credential_id")}, p)
}

func (h *Handler) postGrant(r *http.Request, c domain.Caller) (any, error) {
	in, err := readJSON[coffersdk.GrantRequest](r)
	if err != nil {
		return nil, err
	}
	return h.svc.Grant(r.Context(), c, r.Header.Get("Idempotency-Key"), in)
}

func (h *Handler) getInvocations(r *http.Request, c domain.Caller) (any, error) {
	p, err := pagingOf(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	var unreviewed bool
	switch q.Get("reviewed") {
	case "":
	case "false":
		unreviewed = true
	default:
		return nil, domain.Refuse(coffersdk.ErrInvalid, "reviewed: must be false or absent")
	}
	return h.svc.Queries().ListInvocations(r.Context(), c, domain.InvocationFilter{
		Unreviewed: unreviewed,
		Actor:      q.Get("actor"),
		Action:     q.Get("action"),
		State:      q.Get("state"),
		Credential: q.Get("credential_id"),
	}, p)
}

func (h *Handler) getAudit(r *http.Request, c domain.Caller) (any, error) {
	q, err := wake.ParseQuery(r.URL.Query())
	if err != nil {
		return nil, domain.Refuse(coffersdk.ErrInvalid, "%v", err)
	}
	return h.svc.Queries().Audit(r.Context(), c, q)
}

func pagingOf(r *http.Request) (domain.Paging, error) {
	p := domain.Paging{Before: domain.LastID, Limit: 50}
	q := r.URL.Query()
	if v := q.Get("cursor"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			return p, domain.Refuse(coffersdk.ErrInvalid, "cursor: is not one that coffer returned")
		}
		p.Before = id.String()
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return p, domain.Refuse(coffersdk.ErrInvalid, "limit: must be 1 to 200")
		}
		p.Limit = n
	}
	return p, nil
}
