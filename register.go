package coffer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
	"uuid"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk"
)

// registerCredential registers a secret for the manager's tenant.
// Repeating it with the same key and content returns the same credential.
type registerCredential struct {
	Caller caller
	Key    string
	coffersdk.Registration
}

func (in registerCredential) Validate() error {
	switch {
	case !requestKey.MatchString(in.Key):
		return errRequestKey
	case !credentialName.MatchString(in.Name):
		return refuse(coffersdk.ErrInvalid, "name: 1 to 63 lowercase letters, digits and hyphens")
	case in.Kind != coffersdk.KindToken:
		return refuse(coffersdk.ErrInvalid, "kind: must be token")
	}
	return validSecret(in.Secret, in.ExpiresAt)
}

// validSecret checks a secret without quoting it. A short one could not be
// told from ordinary text in a provider's answer.
func validSecret(secret string, expires time.Time) error {
	if len(secret) < 16 || len(secret) > 8192 {
		return refuse(coffersdk.ErrInvalid, "secret: must be 16 to 8192 characters")
	}
	for _, c := range []byte(secret) {
		if c < 33 || c > 126 {
			return refuse(coffersdk.ErrInvalid, "secret: must be printable ASCII without spaces")
		}
	}
	if !expires.IsZero() && !expires.After(time.Now()) {
		return refuse(coffersdk.ErrInvalid, "expires_at: is in the past")
	}
	return nil
}

func (in registerCredential) fingerprint(key []byte) ([]byte, error) {
	owner, by := in.Caller.tenant, in.Caller.ID
	data, err := json.Marshal([]any{owner, by, in.Key, in.Name, in.Provider, in.Kind, in.Secret, in.ExpiresAt.UTC()})
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil), nil
}

type register struct{ s *Server }

func (h register) Handle(ctx context.Context, in registerCredential) (coffersdk.Credential, error) {
	owner, by := in.Caller.tenant, in.Caller.ID
	if err := h.s.notDeleted(ctx, owner, by); err != nil {
		return coffersdk.Credential{}, err
	}
	fingerprint, err := in.fingerprint(h.s.digestKey)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	c := domain.Register(uuid.NewV7().String(), domain.Credential{Tenant: owner, Name: in.Name, Provider: in.Provider, Kind: in.Kind,
		Creator: by, Registration: in.Key, Fingerprint: fingerprint})
	created, err := h.s.credentials.create(ctx, c)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	if !created {
		old, err := h.s.credentials.registered(ctx, owner, by, in.Key)
		if errors.Is(err, sql.ErrNoRows) {
			return coffersdk.Credential{}, refuse(coffersdk.ErrConflict, "a credential with this name exists")
		}
		if err != nil {
			return coffersdk.Credential{}, err
		}
		if !hmac.Equal(old.Fingerprint, fingerprint) {
			return coffersdk.Credential{}, errKeyReused
		}
		return h.s.credential(ctx, in.Caller, old.ID())
	}
	if err := h.s.credentials.seal(ctx, c, c.Current, in.Secret, in.ExpiresAt); err != nil {
		return coffersdk.Credential{}, err
	}
	return h.s.credential(ctx, in.Caller, c.ID())
}
