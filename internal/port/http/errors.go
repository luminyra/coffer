// Package http serves coffer's REST API over HTTP.
package http

import (
	"errors"
	"net/http"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/trans"
	"github.com/luminyra/writ"
)

// StatusOf returns the HTTP status of a failed request, the contract the
// sdk client reads. Something missing answers like something forbidden, so
// that nobody learns what exists elsewhere.
func StatusOf(err error) int {
	switch {
	case errors.Is(err, domain.ErrUnauthenticated):
		return http.StatusUnauthorized
	case errors.Is(err, coffersdk.ErrDenied), errors.Is(err, domain.ErrNotFound):
		return http.StatusForbidden
	case errors.Is(err, coffersdk.ErrInvalid), errors.Is(err, domain.ErrParams):
		return http.StatusBadRequest
	case errors.Is(err, coffersdk.ErrConflict), errors.Is(err, writ.ErrConflict):
		return http.StatusConflict
	case errors.Is(err, coffersdk.ErrLimited):
		return http.StatusTooManyRequests
	default:
		return http.StatusServiceUnavailable
	}
}

// StatusError gives err the public form of its status: the message of a
// refusal, or the status text and nothing of err itself, which stays in the
// chain for the log.
type StatusError struct {
	Status int
	Err    error
}

func (e StatusError) Error() string {
	if e.Err == nil {
		return http.StatusText(e.Status)
	}
	return http.StatusText(e.Status) + ": " + e.Err.Error()
}

func (e StatusError) Unwrap() error { return e.Err }

func (e StatusError) Problem() *trans.Problem {
	code := map[int]trans.Code{
		http.StatusBadRequest:      trans.InvalidArgument,
		http.StatusUnauthorized:    trans.Unauthenticated,
		http.StatusForbidden:       trans.PermissionDenied,
		http.StatusConflict:        trans.Aborted,
		http.StatusTooManyRequests: trans.ResourceExhausted,
	}[e.Status]
	if code == trans.OK {
		code = trans.Unavailable
	}
	return &trans.Problem{Status: e.Status, Code: code, Message: PublicMessage(e.Status, e.Err)}
}

// PublicMessage returns the caller-safe message for err at status.
func PublicMessage(status int, err error) string {
	if r, ok := errors.AsType[domain.Refusal](err); ok {
		return r.Message()
	}
	if errors.Is(err, domain.ErrParams) {
		// These errors name the parameter and what is wrong with it.
		return err.Error()
	}
	return http.StatusText(status)
}
