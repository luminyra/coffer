package coffer

import (
	"context"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
)

// activateCredential makes a staged version the active one, once its
// ciphertext authenticates, while the expected version is still active.
type activateCredential struct {
	Actor authz.Actor
	ID    string
	coffersdk.Activation
}

type activate struct{ s *Server }

func (h activate) Handle(ctx context.Context, in activateCredential) (coffersdk.Metadata, error) {
	c, err := h.s.credentials.load(ctx, in.ID, tenant(in.Actor))
	if err != nil {
		return coffersdk.Metadata{}, err
	}
	if err := c.Activate(in.Actor.User, in.Expected, in.Candidate); err != nil {
		return coffersdk.Metadata{}, err
	}
	if err := h.s.credentials.verify(ctx, c, in.Candidate); err != nil {
		return coffersdk.Metadata{}, err
	}
	if err := h.s.credentials.save(ctx, c); err != nil {
		return coffersdk.Metadata{}, err
	}
	return metadata(c, 0), nil
}
