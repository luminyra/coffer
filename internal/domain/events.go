package domain

import (
	"github.com/luminyra/coffer/event"
	"github.com/luminyra/writ"
)

// ActorKind identifies the kind of actor in an audit entry.
type ActorKind string

const (
	ActorUser    ActorKind = "user"
	ActorAgent   ActorKind = "agent"
	ActorSystem  ActorKind = "system"
	ActorService ActorKind = "service"
)

// AuditOutcome is the outcome of an audited action.
type AuditOutcome string

const (
	OutcomeSuccess AuditOutcome = "success"
	OutcomeDenied  AuditOutcome = "denied"
	OutcomeFailed  AuditOutcome = "failed"
	OutcomePending AuditOutcome = "pending"
)

// AuditEntry is a pure domain representation of an audit record.
// Outbound adapters translate it to Wake events.
type AuditEntry struct {
	Stream           string
	ActorKind        ActorKind
	ActorID          string
	OnBehalfOfUserID string
	Action           string
	ResourceType     string
	ResourceID       string
	Outcome          AuditOutcome
	Reason           string
	RequestID        string
	Attrs            map[string]any
}

// CallerActorKind returns ActorAgent when c invokes actions, ActorUser otherwise.
func CallerActorKind(c Caller) ActorKind {
	if Invokes(c.Principal) {
		return ActorAgent
	}
	return ActorUser
}

// ManagerAuditEntry builds a successful manager audit entry.
func ManagerAuditEntry(c Caller, action, resourceType, resourceID string, attrs map[string]any) AuditEntry {
	return AuditEntry{
		Stream:       c.Tenant,
		ActorKind:    ActorUser,
		ActorID:      c.ID,
		Action:       action,
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Outcome:      OutcomeSuccess,
		Attrs:        attrs,
	}
}

// AuditRecorded is a domain event whose audit entry is complete.
type AuditRecorded struct {
	writ.EventMeta
	Entry AuditEntry
}

// ApprovalChanged is a domain event signalling that an approval changed,
// ready for outbound relays (NATS outbox and webhooks).
type ApprovalChanged struct {
	writ.EventMeta
	ID   string
	Type event.Type
	Data event.ApprovalData
}
