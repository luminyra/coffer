package coffer

import (
	"context"

	coffersdk "github.com/luminyra/coffer/sdk"
)

// disableCredential stops every use of a credential, for good. Disabling a
// disabled credential changes and audits nothing.
type disableCredential struct {
	Caller caller
	ID     string
}

type disable struct{ s *Server }

func (h disable) Handle(ctx context.Context, in disableCredential) (coffersdk.Credential, error) {
	c, err := h.s.credentials.load(ctx, in.ID, in.Caller.tenant)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if c.Disable(in.Caller.ID) {
		if err := h.s.credentials.save(ctx, c); err != nil {
			return coffersdk.Credential{}, err
		}
	}
	return h.s.credential(ctx, in.Caller, in.ID)
}
