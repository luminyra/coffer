package application

import (
	"context"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// ActivateCredential makes a staged version the active one, once its
// ciphertext authenticates, while the expected version is still active.
type ActivateCredential struct {
	Caller domain.Caller
	ID     string
	coffersdk.Activation
}

type activateHandler struct{ s *Service }

func (h activateHandler) Handle(ctx context.Context, in ActivateCredential) (coffersdk.Credential, error) {
	c, err := h.s.store.LockAndLoadCredential(ctx, in.ID, in.Caller.Tenant)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if err := c.Activate(in.Caller.ID, in.Expected, in.Candidate); err != nil {
		return coffersdk.Credential{}, err
	}
	if _, err := h.s.openSecret(ctx, c, in.Candidate); err != nil {
		return coffersdk.Credential{}, err
	}
	if err := h.s.store.SaveCredential(ctx, c); err != nil {
		return coffersdk.Credential{}, err
	}
	return h.s.queries.Credential(ctx, in.Caller, in.ID)
}
