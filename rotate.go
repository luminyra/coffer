package coffer

import (
	"context"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
)

// rotateCredential stages a new secret version while the expected version
// is still the active one. Activating it is a separate command.
type rotateCredential struct {
	Actor authz.Actor
	ID    string
	coffersdk.Rotation
}

func (in rotateCredential) Validate() error {
	if !validSecret(in.Secret) {
		return coffersdk.ErrInvalid
	}
	return nil
}

type rotate struct{ s *Server }

func (h rotate) Handle(ctx context.Context, in rotateCredential) (coffersdk.Metadata, error) {
	c, err := h.s.credentials.load(ctx, in.ID, tenant(in.Actor))
	if err != nil {
		return coffersdk.Metadata{}, err
	}
	candidate, err := c.Stage(in.Actor.User, in.Expected)
	if err != nil {
		return coffersdk.Metadata{}, err
	}
	if err := h.s.credentials.seal(ctx, c, candidate, in.Secret); err != nil {
		return coffersdk.Metadata{}, err
	}
	if err := h.s.credentials.save(ctx, c); err != nil {
		return coffersdk.Metadata{}, err
	}
	return metadata(c, candidate), nil
}
