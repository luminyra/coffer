package coffer

import (
	"context"

	coffersdk "github.com/luminyra/coffer/sdk"
)

// activateCredential makes a staged version the active one, once its
// ciphertext authenticates, while the expected version is still active.
type activateCredential struct {
	Caller caller
	ID     string
	coffersdk.Activation
}

type activate struct{ s *Server }

func (h activate) Handle(ctx context.Context, in activateCredential) (coffersdk.Credential, error) {
	c, err := h.s.credentials.load(ctx, in.ID, in.Caller.tenant)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if err := c.Activate(in.Caller.ID, in.Expected, in.Candidate); err != nil {
		return coffersdk.Credential{}, err
	}
	if _, err := h.s.credentials.open(ctx, c, in.Candidate); err != nil {
		return coffersdk.Credential{}, err
	}
	if err := h.s.credentials.save(ctx, c); err != nil {
		return coffersdk.Credential{}, err
	}
	return h.s.credential(ctx, in.Caller, in.ID)
}
