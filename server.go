// Package coffer performs described actions at services such as GitHub with
// credentials that its callers never see. It stores the credentials, the
// grants that say which agent may do what with them, the approvals that
// people give, and an audit of all of it. Ward says who is calling.
package coffer

import (
	"cmp"
	"context"
	"embed"
	json "encoding/json/v2"
	"errors"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/action"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/resil"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/trans"
	"github.com/luminyra/wake"
	"github.com/luminyra/writ"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Server is the credential service.
type Server struct {
	db            *cask.DB
	identity      Identity
	engine        *action.Engine
	keys          *safe.Keyring
	digestKey     []byte
	audit         *wake.Recorder
	credentials   credentials
	perCaller     *resil.KeyedLimiter
	perCredential *resil.KeyedLimiter
	paused        sync.Map // when each credential that its provider limits may be used again, by ID
	retention     Retention
	consoleURL    string
	cors          trans.Middleware
	readers       *readers
	mcp           http.Handler // nil when it is off
	cmd           commands
}

// Options are what New builds a Server from. DB, Identity, Keys and
// DigestKey are required.
type Options struct {
	DB       *cask.DB
	Identity Identity
	// Keys seal secrets and results.
	Keys *safe.Keyring
	// DigestKey, 32 bytes, keys the fingerprints of registrations.
	DigestKey []byte
	// Transport replaces the connections to providers, for tests. Nil
	// connects to public addresses only.
	Transport http.RoundTripper
	// PerCaller limits the calls of each agent, one a second with bursts of
	// 60 by default, and PerCredential the requests made with each
	// credential, five a second with bursts of 300.
	PerCaller, PerCredential resil.LimiterConfig
	// Retention defaults to 7 days for results and 90 for parameters.
	Retention Retention
	// ConsoleURL is where managers decide about invocations. Callers whose
	// invocation waits are told.
	ConsoleURL string
	// CORSOrigins are the origins that the console is served from, when that
	// is not this server's own. MCP is not for browsers and admits none.
	CORSOrigins []string
	// MCP, when not nil, serves the actions as MCP tools at /mcp.
	MCP *MCPOptions
	// Events, when not nil, tells others of approvals.
	Events *EventOptions
	// Layers wrap every command, outermost first, outside coffer's own log,
	// validation and transaction layers: otelwrit's middleware, for one.
	Layers []writ.Layer
}

// New creates or updates the schema and returns the server.
func New(ctx context.Context, o Options) (*Server, error) {
	if o.DB == nil || o.Identity == nil || o.Keys == nil || len(o.DigestKey) != 32 {
		return nil, errors.New("coffer: DB, Identity, Keys and a DigestKey of 32 bytes are required")
	}
	catalog, err := action.Builtin()
	if err != nil {
		return nil, err
	}
	engine, err := action.NewEngine(catalog, o.Transport)
	if err != nil {
		return nil, err
	}
	perCaller, err := resil.NewKeyedLimiter(cmp.Or(o.PerCaller, resil.LimiterConfig{Rate: 60, Per: time.Minute, Burst: 60}), 10000)
	if err != nil {
		return nil, err
	}
	perCredential, err := resil.NewKeyedLimiter(cmp.Or(o.PerCredential, resil.LimiterConfig{Rate: 300, Per: time.Minute, Burst: 300}), 10000)
	if err != nil {
		return nil, err
	}
	cors := trans.CORSConfig{AllowedOrigins: o.CORSOrigins, AllowedMethods: []string{http.MethodGet, http.MethodPost},
		AllowedHeaders: []string{"Authorization", "Content-Type", "Idempotency-Key"}, MaxAge: time.Hour}
	if err := cors.Validate(); err != nil {
		return nil, err
	}
	schema, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return nil, err
	}
	if err := o.DB.Migrate(ctx, schema); err != nil {
		return nil, err
	}
	store, err := wake.NewSQL(o.DB, wake.SQLConfig{})
	if err != nil {
		return nil, err
	}
	if err := store.CreateTables(ctx); err != nil {
		return nil, err
	}
	// Chained, so that a change made around coffer shows in VerifyAudit.
	audit, err := wake.New(store, wake.Options{Chain: true, ChainOnly: true})
	if err != nil {
		return nil, err
	}
	s := &Server{db: o.DB, identity: o.Identity, engine: engine, keys: o.Keys, digestKey: append([]byte(nil), o.DigestKey...), audit: audit,
		credentials: credentials{o.DB, o.Keys}, perCaller: perCaller, perCredential: perCredential,
		retention:  Retention{cmp.Or(o.Retention.Results, 7*24*time.Hour), cmp.Or(o.Retention.Params, 90*24*time.Hour)},
		consoleURL: strings.TrimSuffix(o.ConsoleURL, "/"), cors: trans.CORS(cors)}
	if s.readers, err = newReaders(s.identify); err != nil {
		return nil, err
	}
	s.buildCommands(o.Layers, o.Events)
	if o.MCP != nil {
		if s.mcp, err = s.mcpHandler(*o.MCP); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// endpoint answers a request of an authenticated caller.
type endpoint func(r *http.Request, c caller) (any, error)

// Handler serves the API. Errors are application/problem+json responses
// whose status codes the [sdk] client maps back to its errors; a panic in a
// handler becomes a 500 problem.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// For agents. Each checks for itself what its caller may do.
	for pattern, h := range map[string]endpoint{
		"GET /v1/me":           func(_ *http.Request, c caller) (any, error) { return whoami(c), nil },
		"GET /v1/actions":      s.getActions,
		"POST /v1/invocations": s.postInvocation,
		"GET /v1/invocations/{id}": func(r *http.Request, c caller) (any, error) {
			return s.lookInvocation(r.Context(), c, r.PathValue("id"))
		},
	} {
		mux.Handle(pattern, s.serve(h, false))
	}
	// For managers, which serve checks before anything else.
	for pattern, h := range map[string]endpoint{
		"GET /v1/providers":        func(*http.Request, caller) (any, error) { return s.providers(), nil },
		"GET /v1/credentials":      s.getCredentials,
		"POST /v1/credentials":     s.postCredential,
		"GET /v1/credentials/{id}": func(r *http.Request, c caller) (any, error) { return s.credential(r.Context(), c, r.PathValue("id")) },
		"POST /v1/credentials/{id}/versions": func(r *http.Request, c caller) (any, error) {
			in, err := read[coffersdk.Rotation](r)
			if err != nil {
				return nil, err
			}
			return s.cmd.rotate.Handle(r.Context(), rotateCredential{Caller: c, ID: r.PathValue("id"), Rotation: in})
		},
		"POST /v1/credentials/{id}/activate": func(r *http.Request, c caller) (any, error) {
			in, err := read[coffersdk.Activation](r)
			if err != nil {
				return nil, err
			}
			return s.cmd.activate.Handle(r.Context(), activateCredential{Caller: c, ID: r.PathValue("id"), Activation: in})
		},
		"POST /v1/credentials/{id}/disable": func(r *http.Request, c caller) (any, error) {
			return s.cmd.disable.Handle(r.Context(), disableCredential{Caller: c, ID: r.PathValue("id")})
		},
		"POST /v1/credentials/{id}/test": func(r *http.Request, c caller) (any, error) {
			in, err := read[coffersdk.CredentialTest](r)
			if err != nil {
				return nil, err
			}
			return s.testCredential(r.Context(), c, r.PathValue("id"), in)
		},
		"POST /v1/credentials/{id}/versions/{version}/destroy": func(r *http.Request, c caller) (any, error) {
			version, err := strconv.ParseInt(r.PathValue("version"), 10, 64)
			if err != nil {
				return nil, refuse(coffersdk.ErrInvalid, "the version is not a number")
			}
			return s.cmd.destroy.Handle(r.Context(), destroyVersion{Caller: c, ID: r.PathValue("id"), Version: version})
		},
		"GET /v1/grants":  s.getGrants,
		"POST /v1/grants": s.postGrant,
		"POST /v1/grants/{id}/revoke": func(r *http.Request, c caller) (any, error) {
			if _, err := s.cmd.revoke.Handle(r.Context(), revokeGrant{caller: c, id: r.PathValue("id")}); err != nil {
				return nil, err
			}
			return s.oneGrant(r.Context(), c, r.PathValue("id"))
		},
		"GET /v1/approvals": func(r *http.Request, c caller) (any, error) {
			p, err := pagingOf(r)
			if err != nil {
				return nil, err
			}
			return s.listApprovals(r.Context(), c, p)
		},
		"POST /v1/approvals/{id}/approve": func(r *http.Request, c caller) (any, error) {
			in, err := read[coffersdk.Approve](r)
			if err != nil {
				return nil, err
			}
			return s.cmd.decide.Handle(r.Context(), decideInvocation{caller: c, id: r.PathValue("id"), approve: true, digest: in.Digest})
		},
		"POST /v1/approvals/{id}/deny": func(r *http.Request, c caller) (any, error) {
			in, err := read[coffersdk.Deny](r)
			if err != nil {
				return nil, err
			}
			return s.cmd.decide.Handle(r.Context(), decideInvocation{caller: c, id: r.PathValue("id"), reason: in.Reason})
		},
		"GET /v1/invocations": s.getInvocations,
		"POST /v1/invocations/{id}/resolve": func(r *http.Request, c caller) (any, error) {
			in, err := read[coffersdk.Review](r)
			if err != nil {
				return nil, err
			}
			return s.cmd.resolve.Handle(r.Context(), resolveInvocation{caller: c, id: r.PathValue("id"), Review: in})
		},
		"GET /v1/audit": s.getAudit,
	} {
		mux.Handle(pattern, s.serve(h, true))
	}
	root := http.NewServeMux()
	root.Handle("/", s.cors(mux))
	if s.mcp != nil {
		root.Handle("/mcp", s.mcp)
	}
	return trans.Chain(root, trans.Recover(nil))
}

// me is who calls, for the console: which organization their token speaks
// for, and whether they manage its credentials. It grants nothing, as every
// endpoint checks for itself.
type me struct {
	ID           string `json:"id"`
	Name         string `json:"name,omitzero"`
	Organization string `json:"organization_id,omitzero"`
	Manager      bool   `json:"manager"`
}

func whoami(c caller) me {
	return me{c.ID, action.Legible(c.Name), c.Org, manages(c.Principal)}
}

// serve authenticates the caller, applies the limit of agents, and turns
// away everyone but managers when manager is set.
func (s *Server) serve(h endpoint, manager bool) http.Handler {
	return trans.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		result, err := s.answer(r, h, manager)
		if err != nil {
			return statusError{statusOf(err), err}
		}
		status := http.StatusOK
		if i, ok := result.(coffersdk.Invocation); ok && r.Pattern == "POST /v1/invocations" && (i.State == coffersdk.StateWaiting || i.State == coffersdk.StatePending) {
			status = http.StatusAccepted
		}
		return trans.WriteJSON(w, status, result)
	})
}

// maxBody holds the longest parameters, such as the text of an issue, with
// every character escaped.
const maxBody = 512 << 10

func (s *Server) answer(r *http.Request, h endpoint, manager bool) (any, error) {
	c, err := s.authenticate(r, r.Method == http.MethodGet && (manager || r.Pattern == "GET /v1/me"))
	if err != nil {
		return nil, err
	}
	if id := r.PathValue("id"); id != "" {
		if u, err := uuid.Parse(id); err != nil || u.String() != id {
			return nil, refuse(coffersdk.ErrInvalid, "the ID is not a UUID")
		}
	}
	if manager && !manages(c.Principal) {
		if r.Method != http.MethodGet {
			// An agent that tries to approve its own request, for one.
			// The caller's limit bounds how often this is written.
			_, path, _ := strings.Cut(r.Pattern, " ")
			event := wake.Event{Stream: c.tenant, Actor: c.wakeActor(), Action: "manage", Resource: wake.Resource{Type: "endpoint", ID: path}, Outcome: wake.Denied, Reason: "not_a_manager"}
			if _, err := s.audit.Record(r.Context(), event); err != nil {
				return nil, err
			}
		}
		return nil, coffersdk.ErrDenied
	}
	return h(r, c)
}

// maxToken is far more than a token of ward's takes. Without it, whoever has
// none could have coffer hold and pass on what they send.
const maxToken = 8 << 10

// errUnauthenticated answers 401.
var errUnauthenticated = errors.New("no bearer token")

// budget reports whether the credential may be used for one more request:
// it is within coffer's own limit, and its provider did not ask for a pause.
func (s *Server) budget(credential string) error {
	if until, ok := s.paused.Load(credential); ok {
		if time.Now().Before(until.(time.Time)) {
			return refuse(coffersdk.ErrLimited, "the provider limits this credential; try again at %s", until.(time.Time).UTC().Format(time.RFC3339))
		}
		s.paused.Delete(credential)
	}
	if !s.perCredential.Allow(credential) {
		return errCredentialBusy
	}
	return nil
}

// authenticate returns the caller of r. Ward decides about the token. What
// comes before that is never audited: anyone could fill a tenant's audit.
// recent lets what ward said within readersKept do.
func (s *Server) authenticate(r *http.Request, recent bool) (c caller, err error) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || len(token) > maxToken {
		return caller{}, errUnauthenticated
	}
	if recent {
		c, err = s.readers.get(r.Context(), token)
	} else {
		c, err = s.identify(r.Context(), token)
	}
	if err != nil {
		return caller{}, err
	}
	if !manages(c.Principal) && !s.perCaller.Allow(c.tenant+"\x00"+c.ID) {
		return caller{}, refuse(coffersdk.ErrLimited, "too many requests; try again in a minute")
	}
	return c, nil
}

// read decodes a request body. Unknown and repeated members are errors, so
// that a misspelled constraint is not taken for a missing one.
func read[T any](r *http.Request) (T, error) {
	var in T
	if err := json.UnmarshalRead(r.Body, &in, json.RejectUnknownMembers(true)); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			return in, refuse(coffersdk.ErrInvalid, "the request is too large")
		}
		// The error may quote the body, which may hold a secret.
		return in, refuse(coffersdk.ErrInvalid, "the body is not the JSON object that this request needs")
	}
	return in, nil
}

func (s *Server) getActions(r *http.Request, c caller) (any, error) {
	if !invokes(c.Principal) {
		return nil, coffersdk.ErrDenied
	}
	return s.actions(r.Context(), c)
}

func (s *Server) postInvocation(r *http.Request, c caller) (any, error) {
	in, err := read[coffersdk.Call](r)
	if err != nil {
		return nil, err
	}
	out, err := s.invoke(r.Context(), c, r.Header.Get("Idempotency-Key"), in)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Server) getCredentials(r *http.Request, c caller) (any, error) {
	p, err := pagingOf(r)
	if err != nil {
		return nil, err
	}
	return s.listCredentials(r.Context(), c, p)
}

func (s *Server) postCredential(r *http.Request, c caller) (any, error) {
	in, err := read[coffersdk.Registration](r)
	if err != nil {
		return nil, err
	}
	if s.engine.Providers[in.Provider] == nil {
		return nil, refuse(coffersdk.ErrInvalid, "provider: no such provider")
	}
	return s.cmd.register.Handle(r.Context(), registerCredential{Caller: c, Key: r.Header.Get("Idempotency-Key"), Registration: in})
}

func (s *Server) getGrants(r *http.Request, c caller) (any, error) {
	p, err := pagingOf(r)
	if err != nil {
		return nil, err
	}
	q := r.URL.Query()
	return s.listGrants(r.Context(), c, grantFilter{subject: q.Get("subject"), credential: q.Get("credential_id")}, p)
}

func (s *Server) postGrant(r *http.Request, c caller) (any, error) {
	in, err := read[coffersdk.GrantRequest](r)
	if err != nil {
		return nil, err
	}
	return s.grant(r.Context(), c, r.Header.Get("Idempotency-Key"), in)
}

func (s *Server) getInvocations(r *http.Request, c caller) (any, error) {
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
		return nil, refuse(coffersdk.ErrInvalid, "reviewed: must be false or absent")
	}
	return s.listInvocations(r.Context(), c, invocationFilter{unreviewed: unreviewed, actor: q.Get("actor"), action: q.Get("action"), state: q.Get("state"), credential: q.Get("credential_id")}, p)
}

func (s *Server) getAudit(r *http.Request, c caller) (any, error) {
	q, err := wake.ParseQuery(r.URL.Query())
	if err != nil {
		return nil, refuse(coffersdk.ErrInvalid, "%v", err)
	}
	q.Stream = c.tenant
	return s.audit.Query(r.Context(), q)
}

// pagingOf reads cursor and limit, 50 by default and at most 200.
func pagingOf(r *http.Request) (paging, error) {
	p := paging{before: lastID, limit: 50}
	q := r.URL.Query()
	if v := q.Get("cursor"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			return p, refuse(coffersdk.ErrInvalid, "cursor: is not one that coffer returned")
		}
		p.before = id.String()
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			return p, refuse(coffersdk.ErrInvalid, "limit: must be 1 to 200")
		}
		p.limit = n
	}
	return p, nil
}
