package coffer

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/action"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/trans"
	"github.com/luminyra/ward/authz"
	"github.com/luminyra/writ"
)

// refusal is an error whose message the caller may read. It never quotes a
// secret, nor says whether something the caller may not know of exists.
type refusal struct {
	error
	message string
}

func (r refusal) Unwrap() error { return r.error }

// refuse returns an error that answers with err's status and the message.
func refuse(err error, format string, args ...any) error {
	message := fmt.Sprintf(format, args...)
	return refusal{fmt.Errorf("%w: %s", err, message), message}
}

var (
	errRequestKey     = refuse(coffersdk.ErrInvalid, "Idempotency-Key: must be 1 to 100 letters, digits, hyphens and underscores")
	errKeyReused      = refuse(coffersdk.ErrConflict, "this Idempotency-Key was used for something else; use a new one")
	errSubject        = refuse(coffersdk.ErrInvalid, "subject: must be an active machine, or a user with the agent role, in the same organization or owned by you")
	errCredentialBusy = refuse(coffersdk.ErrLimited, "the credential is used too often; try again in a minute")
)

// statusOf returns the HTTP status of a failed request, the contract the
// sdk client reads. Something missing answers like something forbidden, so
// that nobody learns what exists elsewhere. Whatever is not listed is
// coffer's own failure, and nothing is let through.
func statusOf(err error) int {
	switch {
	case errors.Is(err, errUnauthenticated):
		return http.StatusUnauthorized
	case errors.Is(err, coffersdk.ErrDenied), errors.Is(err, authz.ErrDenied), errors.Is(err, sql.ErrNoRows), errors.Is(err, cask.ErrNotFound):
		return http.StatusForbidden
	case errors.Is(err, coffersdk.ErrInvalid), errors.Is(err, authz.ErrInvalid), errors.Is(err, action.ErrParams):
		return http.StatusBadRequest
	case errors.Is(err, coffersdk.ErrConflict), errors.Is(err, writ.ErrConflict):
		return http.StatusConflict
	case errors.Is(err, coffersdk.ErrLimited), errors.Is(err, authz.ErrRateLimited):
		return http.StatusTooManyRequests
	default:
		return http.StatusServiceUnavailable
	}
}

// statusError gives err the public form of its status: the message of a
// refusal, or the status text and nothing of err itself, which stays in the
// chain for the log.
type statusError struct {
	status int
	err    error
}

func (e statusError) Error() string {
	if e.err == nil {
		return http.StatusText(e.status)
	}
	return http.StatusText(e.status) + ": " + e.err.Error()
}

func (e statusError) Unwrap() error { return e.err }

func (e statusError) Problem() *trans.Problem {
	code := map[int]trans.Code{
		http.StatusBadRequest:      trans.InvalidArgument,
		http.StatusUnauthorized:    trans.Unauthenticated,
		http.StatusForbidden:       trans.PermissionDenied,
		http.StatusConflict:        trans.Aborted,
		http.StatusTooManyRequests: trans.ResourceExhausted,
	}[e.status]
	if code == trans.OK {
		code = trans.Unavailable
	}
	return &trans.Problem{Status: e.status, Code: code, Message: publicMessage(e.status, e.err)}
}

func publicMessage(status int, err error) string {
	if r, ok := errors.AsType[refusal](err); ok {
		return r.message
	}
	if errors.Is(err, action.ErrParams) {
		// These errors name the parameter and what is wrong with it.
		return err.Error()
	}
	return http.StatusText(status)
}
