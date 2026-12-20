package coffer

import (
	"context"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
)

// disableCredential stops every local use of a credential. Disabling a
// disabled credential changes and audits nothing.
type disableCredential struct {
	Actor authz.Actor
	ID    string
}

type disable struct{ s *Server }

func (h disable) Handle(ctx context.Context, in disableCredential) (coffersdk.Metadata, error) {
	c, err := h.s.credentials.load(ctx, in.ID, tenant(in.Actor))
	if err != nil {
		return coffersdk.Metadata{}, err
	}
	if c.Disable(in.Actor.User) {
		if err := h.s.credentials.save(ctx, c); err != nil {
			return coffersdk.Metadata{}, err
		}
	}
	return metadata(c, 0), nil
}
