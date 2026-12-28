package domain

import (
	"regexp"
	"time"
)

const (
	// WaitingTime is how long an invocation is up for approval, and
	// ApprovedTime how long its caller has to use the approval.
	WaitingTime  = 24 * time.Hour
	ApprovedTime = 30 * time.Minute
	// MaxWaiting is how many invocations of one caller may be waiting or
	// approved, so that an agent cannot bury the ones that matter.
	MaxWaiting = 20
	// LostAfter is how long an invocation may be pending before sweep settles it.
	LostAfter = time.Minute

	FirstID = "00000000-0000-0000-0000-000000000000"
	LastID  = "ffffffff-ffff-ffff-ffff-ffffffffffff"
)

var (
	requestKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`)
	actionNamePattern = regexp.MustCompile(`^[a-z0-9_.-]{1,100}$`)
)

// ValidRequestKey reports whether s is a valid idempotency / request key.
func ValidRequestKey(s string) bool { return requestKeyPattern.MatchString(s) }

// RequestKeyPattern returns the regular expression string for ValidRequestKey.
func RequestKeyPattern() string { return requestKeyPattern.String() }

// ValidActionName reports whether s is a syntactically valid action name.
func ValidActionName(s string) bool { return actionNamePattern.MatchString(s) }

// Retention is how long coffer keeps what invocations carry. The record
// that an invocation took place, and its request ID, stay.
type Retention struct {
	// Results is how long results stay, sealed, for their callers.
	Results time.Duration
	// Params is how long parameters stay, such as the text of a comment.
	Params time.Duration
}

// Paging is a position in a list, newest first by ID, which is a UUIDv7.
type Paging struct {
	Before string
	Limit  int
}

// InvocationFilter narrows the list of invocations. Empty fields do not.
type InvocationFilter struct {
	Actor      string
	Action     string
	State      string
	Credential string
	Unreviewed bool
}

// Holdings is what a principal's deletion removes, revokes or destroys.
type Holdings struct {
	// Credentials are those of the user's own tenant that are in use, and
	// Secrets the versions of any there whose secret is destroyed.
	Credentials, Secrets int
	// Held are the grants to the principal, with those of the user's own
	// tenant, and Given those in force that they made to others.
	Held, Given int
	// Waiting are the invocations that wait for approval or were approved
	// and have not run, and Results those whose result is kept.
	Waiting, Results int
}

// ActionEffect is what an action does at the provider.
type ActionEffect string

const (
	EffectRead  ActionEffect = "read"
	EffectWrite ActionEffect = "write"
)

// ActionState is how a provider call ended.
type ActionState string

const (
	ActionSuccess ActionState = "success"
	ActionFailed  ActionState = "failed"
	ActionUnknown ActionState = "unknown"
)

// ActionOutcome is what came of a provider call.
type ActionOutcome struct {
	State      ActionState
	Reason     string
	Result     []byte
	Status     int
	UpstreamID string
	Wait       time.Duration
}
