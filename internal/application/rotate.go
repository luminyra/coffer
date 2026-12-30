package application

import (
	"context"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// RotateCredential stages a new secret version while the expected version
// is still the active one. Activating it is a separate command.
type RotateCredential struct {
	Caller domain.Caller
	ID     string
	coffersdk.Rotation
}

func (in RotateCredential) Validate() error { return domain.ValidSecret(in.Secret, in.ExpiresAt) }

type rotateHandler struct{ s *Service }

func (h rotateHandler) Handle(ctx context.Context, in RotateCredential) (coffersdk.Credential, error) {
	c, err := h.s.store.LockAndLoadCredential(ctx, in.ID, in.Caller.Tenant)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	candidate, err := c.Stage(in.Caller.ID, in.Expected)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if err := h.s.sealSecret(ctx, c, candidate, in.Secret, in.ExpiresAt); err != nil {
		return coffersdk.Credential{}, err
	}
	if err := h.s.store.SaveCredential(ctx, c); err != nil {
		return coffersdk.Credential{}, err
	}
	out, err := h.s.queries.Credential(ctx, in.Caller, in.ID)
	out.Candidate = candidate
	return out, err
}
