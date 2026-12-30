package coffer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/luminyra/coffer/event"
	"github.com/luminyra/hail"
	"github.com/luminyra/resil"
)

// Webhook receives what coffer posts to an app's webhook, its webhook.url:
// the events listed in webhook.types.
type Webhook struct {
	// Events are told of the events.
	Events
	// Secrets are the whsec_ secrets of the app's webhook.secrets. List the
	// old and the new one while a secret is rotated.
	Secrets []string
	// Logger records the messages that failed. Nil means slog.Default.
	Logger *slog.Logger
}

// Handler returns the handler of the webhook URL, a hail.Receiver. It answers
// 401 to a request that coffer did not sign, 413 to one over 1 MiB, 500 when a
// function fails, so that coffer sends it again, and 204 otherwise, types it
// does not know included. An event that does not decode is logged and answered
// 204, since no retry would help.
func (w Webhook) Handler() (http.Handler, error) {
	if len(w.Secrets) == 0 {
		return nil, errors.New("coffer: a webhook needs a secret")
	}
	secrets := make([]hail.Secret, len(w.Secrets))
	for i, s := range w.Secrets {
		secret, err := hail.ParseSecret(s)
		if err != nil {
			return nil, fmt.Errorf("coffer: webhook secret %d: %w", i+1, err)
		}
		secrets[i] = secret
	}
	return &hail.Receiver{
		Verifier: hail.Verifier{Secrets: secrets},
		Handle: func(ctx context.Context, id string, body []byte) error {
			err := w.Handle(ctx, id, body)
			if errors.Is(err, event.ErrMalformed) {
				return resil.Stop(err)
			}
			return err
		},
		Logger: cmp.Or(w.Logger, slog.Default()).With(slog.String("source", "coffer")),
	}, nil
}
