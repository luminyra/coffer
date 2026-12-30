package application

import (
	"context"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// DisableCredential stops every use of a credential, for good. Disabling a
// disabled credential changes and audits nothing.
type DisableCredential struct {
	Caller domain.Caller
	ID     string
}

type disableHandler struct{ s *Service }

func (h disableHandler) Handle(ctx context.Context, in DisableCredential) (coffersdk.Credential, error) {
	c, err := h.s.store.LockAndLoadCredential(ctx, in.ID, in.Caller.Tenant)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if c.Disable(in.Caller.ID) {
		if err := h.s.store.SaveCredential(ctx, c); err != nil {
			return coffersdk.Credential{}, err
		}
	}
	return h.s.queries.Credential(ctx, in.Caller, in.ID)
}
