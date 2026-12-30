package domain

import (
	"errors"
	"fmt"

	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/writ"
)

// Refusal is an error whose message the caller may read. It never quotes a
// secret, nor says whether something the caller may not know of exists.
type Refusal struct {
	err     error
	message string
}

func (r Refusal) Error() string   { return r.err.Error() }
func (r Refusal) Unwrap() error   { return r.err }
func (r Refusal) Message() string { return r.message }

// Refuse returns an error that answers with err's status and the message.
func Refuse(err error, format string, args ...any) error {
	message := fmt.Sprintf(format, args...)
	return Refusal{err: fmt.Errorf("%w: %s", err, message), message: message}
}

// Sentinel domain errors.
var (
	// ErrUnauthenticated reports a missing or malformed bearer token.
	ErrUnauthenticated = errors.New("no bearer token")
	// ErrNotFound reports a missing resource (answered like forbidden so
	// callers never learn what exists elsewhere).
	ErrNotFound = errors.New("not found")
	// ErrNotInForce reports that a grant or credential was revoked, disabled
	// or expired after it was looked up.
	ErrNotInForce = errors.New("the grant is no longer in force")
	// ErrParams is a refused set of action parameters. Its message is for
	// the caller and names parameters, never their values.
	ErrParams = errors.New("invalid parameters")

	ErrRequestKey     = Refuse(coffersdk.ErrInvalid, "Idempotency-Key: must be 1 to 100 letters, digits, hyphens and underscores")
	ErrKeyReused      = Refuse(coffersdk.ErrConflict, "this Idempotency-Key was used for something else; use a new one")
	ErrSubject        = Refuse(coffersdk.ErrInvalid, "subject: must be an active machine, or a user with the agent role, in the same organization or owned by you")
	ErrCredentialBusy = Refuse(coffersdk.ErrLimited, "the credential is used too often; try again in a minute")
	ErrNothingShown   = Refuse(coffersdk.ErrConflict, "the invocation's parameters are no longer there as they were asked for; its caller has to repeat the call")
)

// IsRefused reports whether err is the caller's doing (4xx class), which
// command logging logs at info level rather than error level.
func IsRefused(err error) bool {
	return errors.Is(err, ErrUnauthenticated) ||
		errors.Is(err, coffersdk.ErrDenied) ||
		errors.Is(err, ErrNotFound) ||
		errors.Is(err, coffersdk.ErrInvalid) ||
		errors.Is(err, ErrParams) ||
		errors.Is(err, coffersdk.ErrConflict) ||
		errors.Is(err, writ.ErrConflict) ||
		errors.Is(err, coffersdk.ErrLimited)
}
