package coffer

import (
	"context"

	coffersdk "github.com/luminyra/coffer/sdk"
)

// rotateCredential stages a new secret version while the expected version
// is still the active one. Activating it is a separate command.
type rotateCredential struct {
	Caller caller
	ID     string
	coffersdk.Rotation
}

func (in rotateCredential) Validate() error { return validSecret(in.Secret, in.ExpiresAt) }

type rotate struct{ s *Server }

func (h rotate) Handle(ctx context.Context, in rotateCredential) (coffersdk.Credential, error) {
	c, err := h.s.credentials.load(ctx, in.ID, in.Caller.tenant)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	candidate, err := c.Stage(in.Caller.ID, in.Expected)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if err := h.s.credentials.seal(ctx, c, candidate, in.Secret, in.ExpiresAt); err != nil {
		return coffersdk.Credential{}, err
	}
	if err := h.s.credentials.save(ctx, c); err != nil {
		return coffersdk.Credential{}, err
	}
	out, err := h.s.credential(ctx, in.Caller, in.ID)
	out.Candidate = candidate
	return out, err
}
