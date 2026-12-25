package coffer

import (
	"context"
	"encoding/json"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/event"
	"github.com/luminyra/dove"
	"github.com/luminyra/dove/outbox"
	"github.com/luminyra/hail"
	"github.com/luminyra/writ"
	"github.com/luminyra/writ/writsql"
)

// The tables of the events for others, which the migration creates: the
// outbox's, and the webhook queue's.
const (
	EventsTable   = "coffer_events"
	WebhooksTable = "coffer_webhooks"
)

// EventOptions say where the events of package event go. They are stored in
// the transaction of the change they tell of, so that each is sent if and
// only if its change commits: by the outbox's relay and the queue's
// dispatcher, which whoever makes them runs.
type EventOptions struct {
	// Outbox, on EventsTable, takes the events for NATS. Nil publishes none.
	Outbox *outbox.Outbox
	// SubjectPrefix comes before the app and the type in each subject. Empty
	// means event.DefaultSubjectPrefix.
	SubjectPrefix string
	// Queue, on WebhooksTable, takes the webhooks, and Accepts says whether
	// an app's endpoint takes a type of event. Nil sends none.
	Queue   *hail.Queue
	Accepts func(app string, t event.Type) bool
}

// sinks returns what stores the events that a command recorded.
func (o *EventOptions) sinks(db *cask.DB) []writ.Sink {
	if o == nil {
		return nil
	}
	var out []writ.Sink
	if o.Queue != nil && o.Accepts != nil {
		out = append(out, o.enqueue)
	}
	if o.Outbox != nil {
		out = append(out, writsql.Outbox(db, o.Outbox, o.messages, writsql.WithoutHeaders()))
	}
	return out
}

// messages maps an event to its message on NATS, keyed by the invocation.
func (o *EventOptions) messages(_ context.Context, e writ.Event) ([]dove.Message, error) {
	a, ok := e.(*approvalChanged)
	if !ok {
		return nil, nil
	}
	payload, err := a.payload()
	return []dove.Message{{
		ID: a.id, Topic: event.Subject(o.SubjectPrefix, a.data.AppID, a.typ), Key: a.data.InvocationID, Payload: payload, Time: a.At,
		Headers: map[string]string{dove.HeaderContentType: "application/json", event.HeaderType: string(a.typ), event.HeaderApp: a.data.AppID},
	}}, err
}

// enqueue queues the events that an app's endpoint takes, with the same ID
// and body as on NATS.
func (o *EventOptions) enqueue(ctx context.Context, events []writ.Event) error {
	var hooks []hail.Event
	for _, e := range events {
		a, ok := e.(*approvalChanged)
		if !ok || !o.Accepts(a.data.AppID, a.typ) {
			continue
		}
		payload, err := a.payload()
		if err != nil {
			return err
		}
		hooks = append(hooks, hail.Event{ID: a.id, Tenant: a.data.AppID, Key: a.data.InvocationID, Type: string(a.typ), Payload: payload})
	}
	if len(hooks) == 0 {
		return nil
	}
	return o.Queue.Enqueue(ctx, nil, hooks...)
}

// approvalChanged is an event for others, ready to send.
type approvalChanged struct {
	writ.EventMeta
	id   string
	typ  event.Type
	data event.ApprovalData
}

func (a *approvalChanged) payload() ([]byte, error) {
	return json.Marshal(event.Message[event.ApprovalData]{Type: a.typ, Timestamp: a.At, Data: a.data})
}
