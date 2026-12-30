package application

import (
	"context"
	"crypto/hmac"
	"errors"
	"uuid"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// RegisterCredential registers a secret for the manager's tenant.
// Repeating it with the same key and content returns the same credential.
type RegisterCredential struct {
	Caller domain.Caller
	Key    string
	coffersdk.Registration
}

func (in RegisterCredential) Validate() error {
	switch {
	case !domain.ValidRequestKey(in.Key):
		return domain.ErrRequestKey
	case !domain.ValidCredentialName(in.Name):
		return domain.Refuse(coffersdk.ErrInvalid, "name: 1 to 63 lowercase letters, digits and hyphens")
	case in.Kind != coffersdk.KindToken:
		return domain.Refuse(coffersdk.ErrInvalid, "kind: must be token")
	}
	return domain.ValidSecret(in.Secret, in.ExpiresAt)
}

type registerHandler struct{ s *Service }

func (h registerHandler) Handle(ctx context.Context, in RegisterCredential) (coffersdk.Credential, error) {
	owner, by := in.Caller.Tenant, in.Caller.ID
	if err := h.s.notDeleted(ctx, owner, by); err != nil {
		return coffersdk.Credential{}, err
	}
	fingerprint, err := domain.RegistrationFingerprint(h.s.digestKey, owner, by, in.Key, in.Name, in.Provider, in.Kind, in.Secret, in.ExpiresAt)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	c := domain.Register(uuid.NewV7().String(), domain.Credential{
		Tenant:       owner,
		Name:         in.Name,
		Provider:     in.Provider,
		Kind:         in.Kind,
		Creator:      by,
		Registration: in.Key,
		Fingerprint:  fingerprint,
	})
	created, err := h.s.store.CreateCredential(ctx, c)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if !created {
		old, err := h.s.store.FindRegisteredCredential(ctx, owner, by, in.Key)
		if errors.Is(err, domain.ErrNotFound) {
			return coffersdk.Credential{}, domain.Refuse(coffersdk.ErrConflict, "a credential with this name exists")
		}
		if err != nil {
			return coffersdk.Credential{}, err
		}
		if !hmac.Equal(old.Fingerprint, fingerprint) {
			return coffersdk.Credential{}, domain.ErrKeyReused
		}
		return h.s.queries.Credential(ctx, in.Caller, old.ID())
	}
	if err := h.s.sealSecret(ctx, c, c.Current, in.Secret, in.ExpiresAt); err != nil {
		return coffersdk.Credential{}, err
	}
	return h.s.queries.Credential(ctx, in.Caller, c.ID())
}
