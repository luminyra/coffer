package application

import (
	"context"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// DestroyVersion removes the secret of a version that is not in use, or of
// any version of a disabled credential.
type DestroyVersion struct {
	Caller  domain.Caller
	ID      string
	Version int64
}

type destroyHandler struct{ s *Service }

func (h destroyHandler) Handle(ctx context.Context, in DestroyVersion) (coffersdk.Credential, error) {
	c, err := h.s.store.LockAndLoadCredential(ctx, in.ID, in.Caller.Tenant)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if err := c.Destroy(in.Caller.ID, in.Version); err != nil {
		return coffersdk.Credential{}, err
	}
	destroyed, err := h.s.store.DestroyCredentialVersion(ctx, in.ID, in.Version)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if !destroyed {
		return coffersdk.Credential{}, domain.ErrVersion
	}
	if err := h.s.store.SaveCredential(ctx, c); err != nil {
		return coffersdk.Credential{}, err
	}
	return h.s.queries.Credential(ctx, in.Caller, in.ID)
}
