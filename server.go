// Package coffer performs described actions at services such as GitHub with
// credentials that its callers never see. It stores the credentials, the
// grants that say which agent may do what with them, the approvals that
// people give, and an audit of all of it. Ward says who is calling.
//
// This root package is a thin facade composing coffer's 4-layer hexagonal
// architecture under internal/domain, internal/application, internal/port,
// and internal/adapter.
package coffer

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/adapter/action"
	adapteridentity "github.com/luminyra/coffer/internal/adapter/identity"
	"github.com/luminyra/coffer/internal/adapter/outbound"
	"github.com/luminyra/coffer/internal/adapter/persistence"
	"github.com/luminyra/coffer/internal/adapter/ratelimit"
	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/coffer/internal/domain"
	porthttp "github.com/luminyra/coffer/internal/port/http"
	portmcp "github.com/luminyra/coffer/internal/port/mcp"
	"github.com/luminyra/resil"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/wake"
	"github.com/luminyra/writ"
)

// Public type aliases and constants preserved for external callers and internal/app.
type (
	// Identity answers who the holder of a token is and what is currently true
	// of the principals with the given IDs. *authz.Client asks ward.
	Identity = adapteridentity.Provider
	// Retention is how long coffer keeps what invocations carry.
	Retention = domain.Retention
	// Holdings is what a principal's deletion removes, revokes or destroys.
	Holdings = domain.Holdings
	// MCPOptions configure the MCP endpoint.
	MCPOptions = portmcp.Options
	// EventOptions say where the events of package event go.
	EventOptions = outbound.EventOptions
	// UpgradeReport counts rows converted or archived by UpgradeV030.
	UpgradeReport = persistence.UpgradeReport
)

// The tables of the events for others, which the migration creates: the
// outbox's, and the webhook queue's.
const (
	EventsTable   = outbound.EventsTable
	WebhooksTable = outbound.WebhooksTable
)

// Server is the credential service.
type Server struct {
	svc       *application.Service
	http      *porthttp.Handler
	db        *cask.DB
	audit     *wake.Recorder
	engine    *action.Engine
	identity  Identity
	digestKey []byte
	readers   *adapteridentity.ReaderCache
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
	perCaller, err := ratelimit.New(cmp.Or(o.PerCaller, resil.LimiterConfig{Rate: 60, Per: time.Minute, Burst: 60}), 10000)
	if err != nil {
		return nil, err
	}
	perCredential, err := ratelimit.New(cmp.Or(o.PerCredential, resil.LimiterConfig{Rate: 300, Per: time.Minute, Burst: 300}), 10000)
	if err != nil {
		return nil, err
	}
	if err := persistence.Migrate(ctx, o.DB); err != nil {
		return nil, err
	}
	wakeStore, err := wake.NewSQL(o.DB, wake.SQLConfig{})
	if err != nil {
		return nil, err
	}
	if err := wakeStore.CreateTables(ctx); err != nil {
		return nil, err
	}
	// Chained, so that a change made around coffer shows in VerifyAudit.
	recorder, err := wake.New(wakeStore, wake.Options{Chain: true, ChainOnly: true})
	if err != nil {
		return nil, err
	}
	auditor := &outbound.Auditor{Recorder: recorder}
	sinks := append([]writ.Sink{auditor.Sink()}, o.Events.Sinks(o.DB)...)
	svc := application.New(application.Options{
		Store:         persistence.NewStore(o.DB),
		Identity:      &adapteridentity.Adapter{Provider: o.Identity},
		Sealer:        &persistence.Sealer{Keys: o.Keys},
		DigestKey:     o.DigestKey,
		Actions:       &action.Adapter{Engine: engine},
		Auditor:       auditor,
		PerCaller:     perCaller,
		PerCredential: perCredential,
		Retention:     o.Retention,
		ConsoleURL:    o.ConsoleURL,
		Layers:        o.Layers,
		Commit:        writ.CommitTo(o.DB, sinks...),
	})
	readers, err := adapteridentity.NewReaderCache(svc.Identify)
	if err != nil {
		return nil, err
	}
	svc.SetReaders(readers)

	var mcpHandler http.Handler
	if o.MCP != nil {
		mcpHandler, err = portmcp.NewHandler(svc, *o.MCP)
		if err != nil {
			return nil, err
		}
	}
	httpHandler, err := porthttp.New(svc, porthttp.Options{CORSOrigins: o.CORSOrigins, MCP: mcpHandler})
	if err != nil {
		return nil, err
	}
	return &Server{
		svc:       svc,
		http:      httpHandler,
		db:        o.DB,
		audit:     recorder,
		engine:    engine,
		identity:  o.Identity,
		digestKey: append([]byte(nil), o.DigestKey...),
		readers:   readers,
	}, nil
}

// Handler serves the API. Errors are application/problem+json responses
// whose status codes the [sdk] client maps back to its errors; a panic in a
// handler becomes a 500 problem.
func (s *Server) Handler() http.Handler { return s.http.Handler() }

// Sweep settles the invocations whose process ended before it recorded the answer.
func (s *Server) Sweep(ctx context.Context) (int, error) { return s.svc.Sweep(ctx) }

// Clean removes the results and parameters whose time is over, in batches.
func (s *Server) Clean(ctx context.Context) (results, params int64, err error) {
	return s.svc.Clean(ctx)
}

// Rekey authenticates every stored secret and result with the configured
// keyring and seals those under older keys again.
func (s *Server) Rekey(ctx context.Context) (int, error) { return s.svc.Rekey(ctx) }

// VerifyAudit checks the hash chain of every tenant's audit and returns the number of events.
func (s *Server) VerifyAudit(ctx context.Context) (int64, error) { return s.svc.VerifyAudit(ctx) }

// LapseApprovals tells others of the requests and approvals whose time ran out.
func (s *Server) LapseApprovals(ctx context.Context) (int, error) { return s.svc.LapseApprovals(ctx) }

// PrincipalDeleted removes what coffer keeps for a user or machine whom ward deleted.
func (s *Server) PrincipalDeleted(ctx context.Context, app, id string, at time.Time) error {
	return s.svc.PrincipalDeleted(ctx, app, id, at)
}

// DeletePrincipal removes what coffer keeps for a known principal and returns the audit entry count.
func (s *Server) DeletePrincipal(ctx context.Context, app, id string, at time.Time) (int, error) {
	return s.svc.DeletePrincipal(ctx, app, id, at)
}

// Principals returns the users and machines of an app of whom coffer keeps something.
func (s *Server) Principals(ctx context.Context, app string) ([]string, error) {
	return s.svc.Queries().Principals(ctx, app)
}

// Holdings returns what DeletePrincipal would take from a principal.
func (s *Server) Holdings(ctx context.Context, app, id string) (Holdings, error) {
	return s.svc.Queries().Holdings(ctx, app, id)
}

// AppDeleted removes what coffer keeps for an app that ward deleted.
func (s *Server) AppDeleted(ctx context.Context, app string, at time.Time) error {
	return s.svc.AppDeleted(ctx, app, at)
}

// UpgradeV030 migrates a stopped v0.3.0 installation.
func UpgradeV030(ctx context.Context, o Options, apply bool) (UpgradeReport, error) {
	return persistence.UpgradeV030(ctx, persistence.UpgradeOptions{
		DB:        o.DB,
		Keys:      o.Keys,
		DigestKey: o.DigestKey,
		Retention: o.Retention,
	}, apply)
}
