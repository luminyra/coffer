// Package event is what coffer tells other services: the events it publishes
// to NATS JetStream and posts to an app's webhook endpoint, of invocations
// that wait for a manager and of what became of that. They say who asks for
// which action with which credential, and whom to notify. They never carry a
// secret, a token, a parameter of the action, a result, or a text that
// somebody wrote.
//
// It is a module of its own that imports the standard library and dove's
// event envelope alone, so that any service can decode coffer's events. The
// Events of github.com/luminyra/coffer/sdk/go give each event to a function of
// its type; Decode and TypeOf decode a body by hand.
package event

import (
	"cmp"
	"time"

	"github.com/luminyra/dove/envelope"
)

// Type says what an event tells of. coffer may add types, which a receiver
// acknowledges and ignores. Its Matches and MatchesAny compare it with
// patterns such as "approval.*".
type Type = envelope.Type

// The types of event. The data of each is ApprovalData.
const (
	// ApprovalRequested tells of an invocation that a manager has to decide
	// about by ExpireTime. An invocation whose request, or whose approval, ran
	// out or lost its ground is asked for again when its caller repeats the
	// call; that is another event of this type.
	ApprovalRequested Type = "approval.requested"
	// ApprovalApproved tells that a manager approved an invocation. It has
	// not run: its caller has to repeat the call by ExpireTime.
	ApprovalApproved Type = "approval.approved"
	// ApprovalDenied tells that a manager refused an invocation, or took an
	// approval back before it was used. It never runs.
	ApprovalDenied Type = "approval.denied"
	// ApprovalExpired tells that ExpireTime passed. Nobody had decided, or,
	// when DeciderID is set, somebody had approved and the caller did not
	// repeat the call in time. It comes up to a minute later.
	ApprovalExpired Type = "approval.expired"
	// ApprovalCanceled tells that an invocation that waited, or was approved
	// and had not run, is gone, because ward deleted its caller or whose
	// credential it was. Nobody can decide about it any more, and it never
	// runs. It has no URL.
	ApprovalCanceled Type = "approval.canceled"
)

// Types lists every type coffer sends.
var Types = []Type{ApprovalRequested, ApprovalApproved, ApprovalDenied, ApprovalExpired, ApprovalCanceled}

// DefaultSubjectPrefix comes before the app and the type in the NATS subject
// of an event, when coffer's events.subject_prefix is not set.
const DefaultSubjectPrefix = "coffer.events"

// Subject returns the NATS subject that coffer publishes the events of type t
// of app on: prefix, the app and the type, joined by dots, such as
// coffer.events.<app>.approval.requested. An empty prefix means
// DefaultSubjectPrefix.
func Subject(prefix, app string, t Type) string {
	return envelope.Subject(cmp.Or(prefix, DefaultSubjectPrefix), app, t)
}

// Subjects returns the NATS subject filter of every event of app under
// prefix: coffer.events.<app>.> by default. An empty app takes every app's.
func Subjects(prefix, app string) string {
	return envelope.Subjects(cmp.Or(prefix, DefaultSubjectPrefix), app)
}

// The headers of an event published to NATS, besides dove's envelope:
// Dove-Id, the event's ID, and Dove-Key, which is the InvocationID and orders
// the events about it.
const (
	// HeaderType holds the event's Type.
	HeaderType = "Coffer-Event-Type"
	// HeaderApp holds the ID of the app.
	HeaderApp = "Coffer-App-Id"
)

// Message is the body of an event, whose Data is that of its Type. ID is the
// Dove-Id header of a NATS message, or the webhook-id header of a webhook.
type Message[D any] = envelope.Message[D]

// The effects of an action.
const (
	// Read looks at something.
	Read = "read"
	// Write changes something.
	Write = "write"
)

// ApprovalData is an invocation that waits, or waited, for a manager.
//
// Tell GrantorID, or the app's credential managers, of approval.requested,
// and OwnerID, or UserID when it is a person, of the others but
// approval.canceled, whose people may be the ones who are gone. What exactly
// is asked for is only in coffer: send people to URL.
type ApprovalData struct {
	AppID string `json:"appId"`
	// UserID is who asks: a machine, machine_…, or an account with the agent
	// role.
	UserID string `json:"userId"`
	// OwnerID is the user who owns the machine, empty for an account and for
	// a machine of the organization itself.
	OwnerID string `json:"ownerId,omitempty"`
	// OrganizationID is whose credential it is, empty for a person's own.
	OrganizationID string `json:"organizationId,omitempty"`
	// InvocationID names the invocation in coffer's API.
	InvocationID string `json:"invocationId"`
	// Action is what is asked for, such as github.issues.comment, and Effect
	// is Read or Write.
	Action string `json:"action"`
	Effect string `json:"effect"`
	// CredentialID and CredentialName are the credential it would be done
	// with, by the name a manager gave it, never its secret.
	CredentialID   string `json:"credentialId"`
	CredentialName string `json:"credentialName"`
	// GrantorID is the manager whose grant lets UserID ask.
	GrantorID string `json:"grantorId"`
	// RequestTime is when it was put up for approval.
	RequestTime time.Time `json:"requestTime"`
	// ExpireTime is until when a manager can decide; of approval.approved,
	// until when the caller can use the approval.
	ExpireTime time.Time `json:"expireTime"`
	// DeciderID and DecideTime are who approved or denied it, and when. The
	// reason they gave stays in coffer.
	DeciderID  string    `json:"deciderId,omitempty"`
	DecideTime time.Time `json:"decideTime,omitzero"`
	// URL is the invocation in coffer's console, when coffer knows where that
	// is. It lets nobody in who is not signed in as a manager.
	URL string `json:"url,omitempty"`
}

// ErrMalformed marks a body that is not an event, which no retry can handle:
// a consumer should drop it.
var ErrMalformed = envelope.ErrMalformed

// TypeOf returns the type of the event in body.
func TypeOf(body []byte) (Type, error) { return envelope.TypeOf(body) }

// Decode decodes body, the event whose ID is id, as a Message of D, the data
// of its type.
func Decode[D any](id string, body []byte) (Message[D], error) {
	return envelope.Decode[D](id, body)
}
