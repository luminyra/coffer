package coffer

import (
	"context"
	"fmt"

	"github.com/luminyra/coffer/event"
	"github.com/luminyra/dove"
	"github.com/luminyra/dove/envelope"
)

// Events are the functions told of what coffer sends, by webhook or over
// NATS: Webhook takes them for the one, Dove and NewConsumer for the other.
//
// A function that returns an error makes coffer, or the broker, send the
// event again later. The same event may arrive twice, always with the same
// ID: drop one already handled. A nil function drops its events, and so are
// types coffer adds later.
type Events struct {
	// AppID is the app that the receiver serves. An event of any other fails
	// with event.ErrMalformed, so that it is logged and dropped. Empty takes
	// the events of every app.
	AppID string
	// ApprovalRequested is told of an invocation that waits for a manager:
	// notify the grantor, or the organization's credential managers.
	ApprovalRequested func(ctx context.Context, m event.Message[event.ApprovalData]) error
	// ApprovalApproved is told that a manager approved an invocation, which
	// runs once its caller repeats the call.
	ApprovalApproved func(ctx context.Context, m event.Message[event.ApprovalData]) error
	// ApprovalDenied is told that a manager refused an invocation.
	ApprovalDenied func(ctx context.Context, m event.Message[event.ApprovalData]) error
	// ApprovalExpired is told that nobody decided in time, or that an
	// approval was not used in time.
	ApprovalExpired func(ctx context.Context, m event.Message[event.ApprovalData]) error
	// ApprovalCanceled is told that an invocation is gone, because ward
	// deleted its caller: nobody can decide about it any more.
	ApprovalCanceled func(ctx context.Context, m event.Message[event.ApprovalData]) error
}

// Handle gives the event of body, whose ID is id, to the function of its
// type. A body that is not an event is an error matching event.ErrMalformed.
func (e Events) Handle(ctx context.Context, id string, body []byte) error {
	t, err := event.TypeOf(body)
	if err != nil {
		return fmt.Errorf("coffer: %w", err)
	}
	if err := envelope.ForApp(body, e.AppID); err != nil {
		return fmt.Errorf("coffer: %w", err)
	}
	switch t {
	case event.ApprovalRequested:
		return envelope.Deliver(ctx, id, body, e.ApprovalRequested)
	case event.ApprovalApproved:
		return envelope.Deliver(ctx, id, body, e.ApprovalApproved)
	case event.ApprovalDenied:
		return envelope.Deliver(ctx, id, body, e.ApprovalDenied)
	case event.ApprovalExpired:
		return envelope.Deliver(ctx, id, body, e.ApprovalExpired)
	case event.ApprovalCanceled:
		return envelope.Deliver(ctx, id, body, e.ApprovalCanceled)
	}
	return nil
}

// Dove returns a dove handler of the events coffer publishes to NATS, whose
// message ID is the event's ID. A body that is not an event can never be
// handled, so its error is marked dove.Permanent.
func (e Events) Dove() dove.Handler { return dove.EventHandler(e.Handle, event.ErrMalformed) }

// NewConsumer returns a consumer that gives the events of src to e, such as
// a subscription of dove/nats to Subjects("", app). Start it, or run it with
// srv.
func NewConsumer(src dove.Source, e Events, cfg dove.ConsumerConfig) *dove.Consumer {
	return dove.NewConsumer(src, e.Dove(), cfg)
}

// Subjects returns the NATS subject filter of every event that coffer
// publishes of app under prefix, its events.subject_prefix: such as
// coffer.events.<app>.>. An empty prefix means event.DefaultSubjectPrefix,
// and an empty app takes every app's.
func Subjects(prefix, app string) string { return event.Subjects(prefix, app) }
