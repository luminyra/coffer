// Package outbound implements coffer's audit recording/verification and
// transactional outbound event sinks (Wake, Dove outbox, and Hail webhooks).
package outbound

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"uuid"

	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/coffer/internal/domain"
	"github.com/luminyra/wake"
	"github.com/luminyra/writ"
)

// Auditor adapts *wake.Recorder to application.Auditor and provides a writ.Sink
// for transactional audit recording.
type Auditor struct {
	Recorder *wake.Recorder
}

var _ application.Auditor = (*Auditor)(nil)

// Record writes a single domain audit entry outside a command transaction.
func (a *Auditor) Record(ctx context.Context, entry domain.AuditEntry) error {
	_, err := a.Recorder.Record(ctx, wakeEventFromEntry(entry))
	return err
}

// Query queries a tenant's audit stream.
func (a *Auditor) Query(ctx context.Context, q wake.Query) (wake.Page, error) {
	return a.Recorder.Query(ctx, q)
}

// VerifyAll verifies the hash chain of every tenant's audit stream.
func (a *Auditor) VerifyAll(ctx context.Context) (int64, error) {
	streams, err := a.Recorder.Streams(ctx)
	if err != nil {
		return 0, err
	}
	var total int64
	var broken []error
	for _, stream := range streams {
		report, err := a.Recorder.Verify(ctx, stream)
		if err != nil {
			slog.ErrorContext(ctx, "audit chain does not verify", slog.String("tenant", stream), slog.Any("error", err))
			broken = append(broken, fmt.Errorf("%s: %w", stream, err))
			continue
		}
		total += report.Checked
		slog.InfoContext(ctx, "audit chain verified", slog.String("tenant", stream), slog.Int64("events", report.Checked),
			slog.Int64("seq", report.Head.Seq), slog.String("hash", report.Head.Hash))
	}
	return total, errors.Join(broken...)
}

// Sink returns a writ.Sink that writes the Wake event of each domain event a
// command recorded, in the command's transaction.
func (a *Auditor) Sink() writ.Sink {
	return func(ctx context.Context, events []writ.Event) error {
		for _, e := range events {
			record, ok := auditOf(e)
			if !ok {
				continue
			}
			if _, err := a.Recorder.Record(ctx, record); err != nil {
				return err
			}
		}
		return nil
	}
}

func auditOf(e writ.Event) (wake.Event, bool) {
	change := func(tenant, by, request string, version, candidate int64) (wake.Event, bool) {
		return wake.Event{
			Stream:    tenant,
			Actor:     wake.UserActor(by),
			Action:    e.EventName(),
			Resource:  wake.Resource{Type: "credential", ID: e.AggregateID()},
			Outcome:   wake.Success,
			RequestID: request,
			Attrs:     map[string]any{"version": version, "candidate": candidate},
		}, true
	}
	switch e := e.(type) {
	case *domain.Registered:
		return change(e.Tenant, e.By, e.Request, e.Current, 0)
	case *domain.Staged:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, e.Candidate)
	case *domain.Activated:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, 0)
	case *domain.Disabled:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, 0)
	case *domain.Destroyed:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Version, 0)
	case *domain.AuditRecorded:
		return wakeEventFromEntry(e.Entry), true
	}
	return wake.Event{}, false
}

func wakeEventFromEntry(e domain.AuditEntry) wake.Event {
	var actor wake.Actor
	switch e.ActorKind {
	case domain.ActorAgent:
		actor = wake.AgentActor(e.ActorID)
	case domain.ActorSystem:
		actor = wake.SystemActor(e.ActorID)
	case domain.ActorService:
		actor = wake.ServiceActor(e.ActorID)
	default:
		actor = wake.UserActor(e.ActorID)
	}
	if e.OnBehalfOfUserID != "" {
		actor = actor.For(wake.UserActor(e.OnBehalfOfUserID).Principal())
	}
	return wake.Event{
		Stream:    e.Stream,
		Actor:     actor,
		Action:    e.Action,
		Resource:  wake.Resource{Type: e.ResourceType, ID: e.ResourceID},
		Outcome:   wake.Outcome(e.Outcome),
		Reason:    e.Reason,
		RequestID: e.RequestID,
		Attrs:     e.Attrs,
	}
}
