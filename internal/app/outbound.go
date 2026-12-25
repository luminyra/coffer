package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer"
	"github.com/luminyra/coffer/event"
	dovenats "github.com/luminyra/dove/nats"
	"github.com/luminyra/dove/outbox"
	"github.com/luminyra/hail"
	"github.com/luminyra/obs/otelhail"
	"github.com/luminyra/obs/otelresil"
	"github.com/luminyra/obs/telemetry"
	"github.com/luminyra/resil"
	"github.com/luminyra/srv"
	transclient "github.com/luminyra/trans/client"
	"github.com/nats-io/nats.go/jetstream"
)

// outbound sends coffer's events: the options with which commands store
// them, and what takes them from there.
type outbound struct {
	cfg     Config
	options *coffer.EventOptions
	ins     *telemetry.Instruments
	logger  *slog.Logger
}

func newOutbound(cfg Config, db *cask.DB, ins *telemetry.Instruments, logger *slog.Logger) (*outbound, error) {
	queue, err := hail.NewQueue(db.Pool(), hail.QueueConfig{Table: coffer.WebhooksTable, TxOf: db.TxOf, Inject: otelhail.Inject(ins)})
	if err != nil {
		return nil, fmt.Errorf("webhooks: %w", err)
	}
	endpoints := cfg.endpoints()
	o := &coffer.EventOptions{SubjectPrefix: cfg.Events.SubjectPrefix, Queue: queue, Accepts: func(app string, t event.Type) bool {
		ep, ok := endpoints[app]
		return ok && (len(ep.Types) == 0 || ep.Accepts(string(t)))
	}}
	if cfg.Events.Enabled {
		if o.Outbox, err = outbox.New(db.Pool(), outbox.Config{Table: coffer.EventsTable, Dialect: outbox.Postgres}); err != nil {
			return nil, fmt.Errorf("events: %w", err)
		}
	}
	return &outbound{cfg, o, ins, logger}, nil
}

// run adds the webhook dispatcher and, with events.enabled, the relay to
// NATS to lifecycle.
func (o *outbound) run(lifecycle *srv.App) error {
	dispatcher, err := o.dispatcher()
	if err != nil {
		return fmt.Errorf("webhooks: %w", err)
	}
	lifecycle.Add(srv.Serve("webhooks", dispatcher))
	if !o.cfg.Events.Enabled {
		return nil
	}
	// In the background, so that coffer serves, and keeps the events, while
	// NATS is away.
	nc, err := dovenats.Connect(o.cfg.Events.NATS, dovenats.ConnectOptions{Name: "coffer", Logger: o.logger, Retry: true})
	if err != nil {
		return srv.UsageError(redactNATS("events", err, o.cfg.Events.NATS.URL))
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return fmt.Errorf("events: %w", err)
	}
	box, e := o.options.Outbox, o.cfg.Events
	relay := box.Relay(dovenats.NewStreamPublisher(js, eventStream(e)), outbox.RelayConfig{
		Interval: e.Interval, Concurrency: e.Concurrency, Retention: e.Retention,
		Retry:   otelresil.New(o.ins).Retry("events", resil.Retry{Delay: 100 * time.Millisecond, MaxDelay: 30 * time.Second}),
		Claimer: box.Claimer(), Logger: o.logger,
	})
	lifecycle.Add(srv.Hook("events-nats", nil, func(context.Context) error { nc.Close(); return nil }))
	lifecycle.Add(srv.Serve("events", relay))
	return nil
}

// eventStream describes the stream that coffer creates. An existing one is
// left as its owner configured it.
func eventStream(cfg Events) jetstream.StreamConfig {
	return jetstream.StreamConfig{
		Name: cfg.Stream, Description: "coffer's events: approvals", Subjects: []string{cfg.SubjectPrefix + ".>"},
		MaxAge: cfg.MaxAge, Storage: jetstream.FileStorage, Duplicates: 2 * time.Minute,
	}
}

// dispatcher posts the queued webhooks to the apps' endpoints.
func (o *outbound) dispatcher() (*hail.Dispatcher, error) {
	client, err := webhookClient(o.cfg.Webhooks.AllowPrivateNetworks)
	if err != nil {
		return nil, err
	}
	// The path of an app's URL may hold a secret, like its query.
	client.Transport = o.ins.HTTPTransport(client.Transport, telemetry.WithRedactedPath())
	sender := &hail.Sender{Client: client, UserAgent: "coffer", Timeout: o.cfg.Webhooks.Timeout}
	endpoints := o.cfg.endpoints()
	return hail.NewDispatcher(o.options.Queue, hail.ResolverFunc(func(_ context.Context, app string) (hail.Endpoint, error) {
		if ep, ok := endpoints[app]; ok {
			return ep, nil
		}
		return hail.Endpoint{}, hail.ErrNoEndpoint
	}), hail.DispatcherConfig{
		Interval: o.cfg.Webhooks.Interval, Timeout: o.cfg.Webhooks.Timeout, Lifetime: o.cfg.Webhooks.Lifetime,
		Send: sender.Send, Middleware: []hail.Middleware{otelhail.Middleware(o.ins)}, Extract: otelhail.Extract(o.ins),
		OnOutcome: otelhail.OnOutcome(o.ins, nil), Logger: o.logger,
	})
}

// webhookClient follows no redirect and, unless private networks are
// allowed, refuses internal addresses.
func webhookClient(private bool) (*http.Client, error) {
	base := http.DefaultTransport.(*http.Transport).Clone()
	base.MaxIdleConnsPerHost = hail.DefaultInFlight
	if private {
		return &http.Client{Transport: base, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
	}
	guard, err := transclient.NewGuard(transclient.GuardConfig{MaxRedirects: -1})
	if err != nil {
		return nil, err
	}
	return guard.Client(base), nil
}
