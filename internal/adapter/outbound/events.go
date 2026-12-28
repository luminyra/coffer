package outbound

import (
	"context"
	"encoding/json"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/event"
	"github.com/luminyra/coffer/internal/domain"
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

// Sinks returns the writ.Sinks that persist approval events in the command transaction.
func (o *EventOptions) Sinks(db *cask.DB) []writ.Sink {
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

func approvalPayload(a *domain.ApprovalChanged) ([]byte, error) {
	return json.Marshal(event.Message[event.ApprovalData]{Type: a.Type, Timestamp: a.At, Data: a.Data})
}

func (o *EventOptions) messages(_ context.Context, e writ.Event) ([]dove.Message, error) {
	a, ok := e.(*domain.ApprovalChanged)
	if !ok {
		return nil, nil
	}
	payload, err := approvalPayload(a)
	return []dove.Message{{
		ID:      a.ID,
		Topic:   event.Subject(o.SubjectPrefix, a.Data.AppID, a.Type),
		Key:     a.Data.InvocationID,
		Payload: payload,
		Time:    a.At,
		Headers: map[string]string{
			dove.HeaderContentType: "application/json",
			event.HeaderType:       string(a.Type),
			event.HeaderApp:        a.Data.AppID,
		},
	}}, err
}

func (o *EventOptions) enqueue(ctx context.Context, events []writ.Event) error {
	var hooks []hail.Event
	for _, e := range events {
		a, ok := e.(*domain.ApprovalChanged)
		if !ok || !o.Accepts(a.Data.AppID, a.Type) {
			continue
		}
		payload, err := approvalPayload(a)
		if err != nil {
			return err
		}
		hooks = append(hooks, hail.Event{
			ID:      a.ID,
			Tenant:  a.Data.AppID,
			Key:     a.Data.InvocationID,
			Type:    string(a.Type),
			Payload: payload,
		})
	}
	if len(hooks) == 0 {
		return nil
	}
	return o.Queue.Enqueue(ctx, nil, hooks...)
}
