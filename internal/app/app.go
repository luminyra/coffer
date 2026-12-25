package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer"
	"github.com/luminyra/disc"
	"github.com/luminyra/disc/consul"
	"github.com/luminyra/ioc"
	"github.com/luminyra/obs/otelcask"
	"github.com/luminyra/obs/otelresil"
	"github.com/luminyra/obs/oteltick"
	"github.com/luminyra/obs/oteltrans"
	"github.com/luminyra/obs/telemetry"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/seal/workload"
	"github.com/luminyra/sl"
	"github.com/luminyra/srv"
	"github.com/luminyra/tick"
	"github.com/luminyra/ward/authz"
	ward "github.com/luminyra/ward/sdk"
	"github.com/luminyra/writ"
	"github.com/luminyra/writ/otelwrit"
)

// Options are the parts of Run that a test or a main function chooses.
type Options struct {
	// Version is reported in telemetry.
	Version string
	// Log receives the log; nil means standard error.
	Log io.Writer
	// Lookup reads the environment; nil means os.LookupEnv.
	Lookup func(string) (string, bool)
	// Started, when set, is called once every listener accepts, with the
	// bound address of each: "api" and "internal".
	Started func(map[string]net.Addr)
}

// baseLogger is the logger before telemetry wraps it: the telemetry reports
// failed exports to it, so that they are not exported in turn.
type baseLogger struct{ *slog.Logger }

// Run serves the credential API until ctx ends, then drains and shuts down.
// args are the command-line arguments.
func Run(ctx context.Context, args []string, o Options) (err error) {
	out := output(o)
	cfg, err := Load(args, o.Lookup, out)
	if err != nil {
		return err
	}
	logger := sl.New(out, cfg.Log, telemetry.LogMiddleware())
	slog.SetDefault(logger)
	logger.Info("coffer starting", slog.String("version", o.Version), slog.Any("config", Program(o.Lookup, out).Redact(cfg)))

	c := ioc.New()
	register(c, cfg, o, logger)
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		err = errors.Join(err, c.Close(ctx))
	}()
	s, err := c.Resolve[*Service]()
	if err != nil {
		return err
	}
	return s.lifecycle.Run(ctx)
}

// VerifyAudit checks the hash chains of the audit and returns the number of
// events. args are the command-line arguments after the command.
func VerifyAudit(ctx context.Context, args []string, o Options) (int64, error) {
	out := output(o)
	cfg, err := Load(args, o.Lookup, out)
	if err != nil {
		return 0, err
	}
	slog.SetDefault(sl.New(out, cfg.Log))
	db, err := open(cfg, nil)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	s, err := newServer(ctx, cfg, db, nobody{}, nil)
	if err != nil {
		return 0, err
	}
	return s.VerifyAudit(ctx)
}

// nobody is the identity of the commands that serve no one.
type nobody struct{}

func (nobody) Principals(context.Context, string, ...string) (authz.Principals, error) {
	return authz.Principals{}, authz.ErrDenied
}

// Rekey seals every stored secret and result under the first key of the
// keyring and returns how many it changed. args are the command-line
// arguments after the rekey command.
func Rekey(ctx context.Context, args []string, o Options) (int, error) {
	out := output(o)
	cfg, err := Load(args, o.Lookup, out)
	if err != nil {
		return 0, err
	}
	slog.SetDefault(sl.New(out, cfg.Log))
	db, err := open(cfg, nil)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	s, err := newServer(ctx, cfg, db, nobody{}, nil)
	if err != nil {
		return 0, err
	}
	count, err := s.Rekey(ctx)
	if err != nil {
		// Rekey's errors carry no key or secret material.
		slog.ErrorContext(ctx, "rekey interrupted", slog.Int("changed", count), slog.Any("error", err))
		return count, errors.New("rekey interrupted; retain all keys and retry")
	}
	return count, nil
}

// DeletePrincipals removes what coffer keeps for users and machines of an app
// whom Ward deleted without coffer hearing of it, and says on stdout what
// became of each. args are the command's: the app, the IDs, and then flags.
func DeletePrincipals(ctx context.Context, args []string, o Options, stdout io.Writer) error {
	n := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") })
	if n < 0 {
		n = len(args)
	}
	if n < 2 {
		return srv.UsageError(errors.New("usage: coffer principal delete APP ID... [flags]"))
	}
	out := output(o)
	cfg, err := Load(args[n:], o.Lookup, out)
	if err != nil {
		return err
	}
	slog.SetDefault(sl.New(out, cfg.Log))
	db, err := open(cfg, nil)
	if err != nil {
		return err
	}
	defer db.Close()
	s, err := newServer(ctx, cfg, db, nobody{}, nil)
	if err != nil {
		return err
	}
	for _, id := range args[1:n] {
		changes, err := s.DeletePrincipal(ctx, args[0], id, time.Now())
		if err != nil {
			return fmt.Errorf("%s: %w", id, err)
		}
		if _, err := fmt.Fprintf(stdout, "%s %s: %d changes\n", args[0], id, changes); err != nil {
			return err
		}
	}
	return nil
}

func output(o Options) io.Writer {
	if o.Log == nil {
		return os.Stderr
	}
	return o.Log
}

// open opens the database. The error keeps the cause without the
// connection URL or password.
func open(cfg Config, hook cask.Hook) (*cask.DB, error) {
	db, err := cask.Open("pgx", cfg.Database, cask.Config{Dialect: cask.Postgres, Hook: hook})
	if err != nil {
		return nil, redact("cannot open the Coffer database", err, cfg.Database)
	}
	return db, nil
}

// newServer creates or updates the schema and returns the credential
// server, which asks people who is calling, tells others of approvals as
// events says, and wraps its commands in layers. Validate has
// checked the keys.
func newServer(ctx context.Context, cfg Config, db *cask.DB, people coffer.Identity, events *coffer.EventOptions, layers ...writ.Layer) (*coffer.Server, error) {
	keys, err := safe.ParseKeyring(cfg.Keys)
	if err != nil {
		return nil, srv.UsageError(errors.New("keys: invalid keyring"))
	}
	digest, err := safe.ParseKey(cfg.DigestKey)
	if err != nil {
		return nil, srv.UsageError(errors.New("digest_key: invalid key"))
	}
	var mcp *coffer.MCPOptions
	if cfg.MCP.Enabled {
		mcp = &coffer.MCPOptions{Hosts: cfg.MCP.Hosts, Version: srv.Version()}
	}
	s, err := coffer.New(ctx, coffer.Options{
		DB: db, Identity: people, Keys: keys, DigestKey: digest, Events: events, Layers: layers,
		PerCaller: cfg.Limits.PerCaller, PerCredential: cfg.Limits.PerCredential,
		Retention: coffer.Retention(cfg.Retention), ConsoleURL: cfg.ConsoleURL, CORSOrigins: cfg.CORSOrigins, MCP: mcp,
	})
	if err != nil {
		return nil, redact("cannot initialize the Coffer schema or keys", err, cfg.Database)
	}
	return s, nil
}

// register adds coffer's parts to c. The container closes them in reverse:
// the database before the telemetry.
func register(c *ioc.Container, cfg Config, o Options, logger *slog.Logger) {
	c.Supply(cfg)
	c.Supply(o)
	c.Supply(baseLogger{logger})
	c.Provide(func(c *ioc.Container) (*telemetry.Instruments, error) {
		cfg := c.Need[Config]()
		tc := cfg.Telemetry
		// The internal listener serves /metrics.
		tc.Prometheus = tc.Prometheus || !cfg.Internal.Disabled
		ins, err := telemetry.Setup(context.Background(), tc,
			telemetry.WithService("coffer", c.Need[Options]().Version), telemetry.WithErrorLogger(c.Need[baseLogger]().Logger))
		if err != nil {
			return nil, fmt.Errorf("telemetry: %w", err)
		}
		return ins, nil
	})
	// With telemetry.otlp_logs, records also go to the collector.
	c.Provide(func(c *ioc.Container) (*slog.Logger, error) {
		logger := slog.New(c.Need[*telemetry.Instruments]().LogHandler(c.Need[baseLogger]().Handler()))
		slog.SetDefault(logger)
		return logger, nil
	})
	c.Provide(func(c *ioc.Container) (*cask.DB, error) {
		return open(c.Need[Config](), otelcask.Hook(c.Need[*telemetry.Instruments]()))
	})
	c.Provide(func(c *ioc.Container) (membership, error) {
		cfg := c.Need[Config]()
		d, a, err := consul.Join(cfg.Discovery, "coffer", map[string]string{disc.MetaProtocol: "http"}, c.Need[*slog.Logger]())
		if err != nil {
			return membership{}, srv.UsageError(fmt.Errorf("discovery: %w", err))
		}
		id, err := workload.New(cfg.Identity, "coffer", c.Need[*slog.Logger]())
		if err != nil {
			return membership{}, srv.UsageError(fmt.Errorf("identity: %w", err))
		}
		return membership{d, a, id}, nil
	})
	// Ward's delegation API, by name and with coffer's identity when they
	// are configured.
	c.Provide(func(c *ioc.Container) (*oteltrans.HTTPClient, error) {
		cfg, m, ins := c.Need[Config](), c.Need[membership](), c.Need[*telemetry.Instruments]()
		client, err := oteltrans.NewHTTPClient(ins, oteltrans.HTTPConfig{
			Name: "ward", Target: cfg.WardOrigin, Discoverer: m.discoverer, Identity: m.identity,
			Timeout: 5 * time.Second, Metrics: otelresil.New(ins),
		})
		if err != nil {
			return nil, srv.UsageError(fmt.Errorf("ward_origin: %w", err))
		}
		return client, nil
	})
	c.Provide(newService)
}

// membership is coffer's place among the services: the discoverer of
// disc:/// targets and the announcer, both nil without discovery, and its
// identity, nil without one.
type membership struct {
	discoverer disc.Discoverer
	announcer  *disc.Announcer
	identity   *workload.Identity
}

// Service is the assembled coffer process: the internal listener first, so
// that coffer answers /livez while it migrates, then the schema and the
// credential API.
type Service struct {
	lifecycle *srv.App
}

func newService(c *ioc.Container) (*Service, error) {
	cfg, logger, ins := c.Need[Config](), c.Need[*slog.Logger](), c.Need[*telemetry.Instruments]()
	db, m, client := c.Need[*cask.DB](), c.Need[membership](), c.Need[*oteltrans.HTTPClient]()
	people, err := authz.NewClientWith(client.Origin, client.Client)
	if err != nil {
		return nil, srv.UsageError(fmt.Errorf("ward_origin: %w", err))
	}
	out, err := newOutbound(cfg, db, ins, logger)
	if err != nil {
		return nil, err
	}
	life := cfg.Lifecycle
	life.Logger = logger
	if m.announcer != nil && life.WithdrawTimeout == 0 {
		// The announcer withdraws coffer before the API drains.
		life.WithdrawTimeout = cmp.Or(cfg.Discovery.Announce.Timeout, 5*time.Second)
	}
	lifecycle, err := srv.New(life)
	if err != nil {
		return nil, srv.UsageError(err)
	}
	lifecycle.Check("postgres", db.Ping)

	var deleter deleter
	addrs := map[string]func() net.Addr{}
	if !cfg.Internal.Disabled {
		routes := map[string]http.Handler{"GET /metrics": ins.PrometheusHandler()}
		if hook := cfg.Ward.Webhook; hook.configured() {
			h, err := ward.Webhook{Events: deletions(&deleter), Secrets: hook.Secrets, AppSecrets: hook.AppSecrets, Logger: logger}.Handler()
			if err != nil {
				return nil, srv.UsageError(fmt.Errorf("ward.webhook: %w", err))
			}
			routes["POST "+hook.Path] = h
		}
		internal := lifecycle.InternalServer(cfg.Internal.Addr, routes)
		addrs["internal"] = internal.Addr
		lifecycle.Add(srv.Serve("internal", internal))
	}
	api := &http.Server{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 40 * time.Second,
		IdleTimeout:  time.Minute,
		ErrorLog:     slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
		TLSConfig:    m.identity.ServerTLS(),
	}
	if m.identity != nil {
		lifecycle.Add(srv.Worker("identity", m.identity.Run))
	}
	jobs := &tick.Scheduler{Logger: logger, Observe: oteltick.Observe(ins, nil), ShutdownTimeout: 5 * time.Second}
	lifecycle.Add(srv.Hook("schema", func(ctx context.Context) error {
		// Each command gets a span and writ.call.duration.
		s, err := newServer(ctx, cfg, db, people, out.options, otelwrit.Middleware(ins))
		if err != nil {
			return err
		}
		deleter.Store(s)
		schedule(jobs, ins, s, logger)
		// The calling service, such as ward checking an owner, by its
		// certificate or service token.
		handler := m.identity.HTTP(s.Handler())
		if cfg.AccessLog {
			handler = sl.HTTPMiddleware(logger, sl.HTTPConfig{RequestIDHeader: "X-Request-Id"})(handler)
		}
		// Outermost, so that the access log records the server span.
		api.Handler = ins.HTTP(handler)
		return nil
	}, nil))
	lifecycle.Add(srv.Worker("jobs", jobs.Run))
	// The events after the schema, whose tables they are in.
	if err := out.run(lifecycle); err != nil {
		return nil, err
	}
	if cfg.Ward.Events.Enabled {
		consumer, closeNATS, err := wardConsumer(cfg.Ward.Events, &deleter, logger)
		if err != nil {
			return nil, srv.UsageError(redactNATS("ward.events", err, cfg.Ward.Events.NATS.URL))
		}
		lifecycle.Add(srv.Hook("ward-nats", nil, closeNATS))
		lifecycle.Add(srv.Serve("ward", consumer))
	} else if !cfg.Ward.Webhook.configured() {
		logger.Warn("coffer does not hear of whom Ward deletes, and keeps their grants and requests: set ward.events or ward.webhook")
	}
	server := srv.HTTP(cfg.Addr, api)
	addrs["api"] = server.Addr
	lifecycle.Add(srv.Serve("api", server))
	if m.announcer != nil {
		lifecycle.Add(srv.Serve("announce", m.announcer))
	}
	lifecycle.Add(srv.Hook("ward-client", nil, func(context.Context) error { client.Close(); return nil }))
	started := c.Need[Options]().Started
	lifecycle.Add(srv.Hook("started", func(context.Context) error {
		bound := map[string]net.Addr{}
		for name, addr := range addrs {
			if a := addr(); a != nil {
				bound[name] = a
				logger.Info("listening", slog.String("listener", name), slog.String("address", a.String()))
			}
		}
		if started != nil {
			started(bound)
		}
		return nil
	}, nil))
	return &Service{lifecycle: lifecycle}, nil
}

// schedule adds coffer's upkeep to jobs. Every replica runs it; what one is
// doing, the others skip or find done.
func schedule(jobs *tick.Scheduler, ins *telemetry.Instruments, s *coffer.Server, logger *slog.Logger) {
	jobs.Add(
		oteltick.Job(ins, tick.Job{Name: "invocations.sweep", Schedule: tick.Every(time.Minute), Run: func(ctx context.Context) error {
			n, err := s.Sweep(ctx)
			if n > 0 {
				logger.WarnContext(ctx, "settled invocations that never finished", slog.Int("count", n))
			}
			return err
		}}),
		oteltick.Job(ins, tick.Job{Name: "approvals.lapse", Schedule: tick.Every(time.Minute), Run: func(ctx context.Context) error {
			_, err := s.LapseApprovals(ctx)
			return err
		}}),
		oteltick.Job(ins, tick.Job{Name: "invocations.clean", Schedule: tick.Every(time.Hour), Run: func(ctx context.Context) error {
			results, params, err := s.Clean(ctx)
			if results+params > 0 {
				logger.InfoContext(ctx, "removed what was kept long enough", slog.Int64("results", results), slog.Int64("params", params))
			}
			return err
		}}),
		oteltick.Job(ins, tick.Job{Name: "audit.verify", Schedule: tick.Every(24 * time.Hour), Run: func(ctx context.Context) error {
			_, err := s.VerifyAudit(ctx)
			return err
		}}),
	)
}
