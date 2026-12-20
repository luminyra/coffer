package coffer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"uuid"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/ward/authz"
)

// registerCredential registers a secret for the administrator's tenant.
// Repeating it with the same key and secret returns the same credential.
type registerCredential struct {
	Actor  authz.Actor
	Key    string
	Secret string
}

func (in registerCredential) Validate() error {
	if !requestKey.MatchString(in.Key) || !validSecret(in.Secret) {
		return coffersdk.ErrInvalid
	}
	return nil
}

type register struct{ s *Server }

func (h register) Handle(ctx context.Context, in registerCredential) (coffersdk.Metadata, error) {
	owner := tenant(in.Actor)
	mac := hmac.New(sha256.New, h.s.digestKey)
	mac.Write([]byte(owner + "\x00" + in.Actor.User + "\x00" + in.Key + "\x00" + in.Secret))
	fingerprint := mac.Sum(nil)
	c := domain.Register(uuid.NewV7().String(), owner, in.Actor.User, in.Key, fingerprint)
	created, err := h.s.credentials.create(ctx, c)
	if err != nil {
		return coffersdk.Metadata{}, err
	}
	if !created {
		if c, err = h.s.credentials.registered(ctx, owner, in.Actor.User, in.Key); err != nil {
			return coffersdk.Metadata{}, err
		}
		if !hmac.Equal(c.Fingerprint, fingerprint) {
			return coffersdk.Metadata{}, coffersdk.ErrConflict
		}
		return metadata(c, 0), nil
	}
	if err := h.s.credentials.seal(ctx, c, c.Current, in.Secret); err != nil {
		return coffersdk.Metadata{}, err
	}
	return metadata(c, 0), nil
}

// metadata describes a credential, with a staged candidate version.
func metadata(c *domain.Credential, candidate int64) coffersdk.Metadata {
	return coffersdk.Metadata{ID: c.ID(), Active: !c.Disabled, Version: c.Current, Candidate: candidate}
}
