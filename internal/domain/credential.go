// Package domain holds coffer's credential aggregate: the rules for
// registering, rotating, activating and disabling a credential, and the
// events those changes record. It knows nothing of SQL, Ward or secrets:
// the application layer seals and opens the versions.
package domain

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"time"

	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/writ"
)

var (
	credentialNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	idPattern             = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
)

// ValidCredentialName reports whether name is a valid credential name.
func ValidCredentialName(name string) bool { return credentialNamePattern.MatchString(name) }

// ValidID reports whether s is a positive decimal ID without leading zeros.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// IDPattern returns the regular expression string for ValidID.
func IDPattern() string { return idPattern.String() }

// ValidSecret checks a secret without quoting it. A short one could not be
// told from ordinary text in a provider's answer.
func ValidSecret(secret string, expires time.Time) error {
	if len(secret) < 16 || len(secret) > 8192 {
		return Refuse(coffersdk.ErrInvalid, "secret: must be 16 to 8192 characters")
	}
	for _, c := range []byte(secret) {
		if c < 33 || c > 126 {
			return Refuse(coffersdk.ErrInvalid, "secret: must be printable ASCII without spaces")
		}
	}
	if !expires.IsZero() && !expires.After(time.Now()) {
		return Refuse(coffersdk.ErrInvalid, "expires_at: is in the past")
	}
	return nil
}

// RegistrationFingerprint computes the HMAC fingerprint of a credential registration.
func RegistrationFingerprint(key []byte, tenant, by, reqKey, name, provider, kind, secret string, expires time.Time) ([]byte, error) {
	data, err := json.Marshal([]any{tenant, by, reqKey, name, provider, kind, secret, expires.UTC()})
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil), nil
}

// The refusals of the credential rules. They wrap the sdk errors whose
// HTTP statuses the API answers with.
var (
	// ErrDisabled refuses a change to a disabled credential.
	ErrDisabled = fmt.Errorf("the credential is disabled: %w", coffersdk.ErrDenied)
	// ErrStale refuses a change that expected another active version.
	ErrStale = fmt.Errorf("the expected version is not the active one: %w", coffersdk.ErrConflict)
	// ErrCandidate refuses to activate a version that is not a staged one
	// newer than the active version.
	ErrCandidate = fmt.Errorf("the candidate is not a newer staged version: %w", coffersdk.ErrConflict)
	// ErrInUse refuses to destroy the active version.
	ErrInUse = fmt.Errorf("the version is in use: %w", coffersdk.ErrConflict)
	// ErrVersion refuses a version that does not exist or was destroyed.
	ErrVersion = fmt.Errorf("no such version: %w", coffersdk.ErrConflict)
)

// Credential is a registered credential of a tenant. Its Root carries its
// ID and the events its changes record; the store locks the credential
// for a change, so it keeps no revision. Current and Latest are the
// versions of the secret itself.
type Credential struct {
	writ.Root
	Tenant string
	// Name is unique in the tenant. Provider and Kind say what the secret
	// is for; nothing changes them, so a secret cannot be sent elsewhere.
	Name     string
	Provider string
	Kind     string
	// Creator and Registration name the registration request, which makes
	// registering idempotent; Fingerprint keys the secret it registered.
	Creator      string
	Registration string
	Fingerprint  []byte
	// Current is the active secret version, the one invocations use.
	Current int64
	// Latest is the newest staged secret version, Current or newer.
	Latest   int64
	Disabled bool
}

// Register makes c, of which the ID, Tenant, Name, Provider, Kind, Creator,
// Registration and Fingerprint are set, a new credential whose first secret
// version is active.
func Register(id string, c Credential) *Credential {
	c.Root, c.Current, c.Latest = writ.NewRoot(id), 1, 1
	c.Record(&Registered{Name: "credential.register", Tenant: c.Tenant, By: c.Creator, Request: c.Registration, Current: 1})
	return &c
}

// Stage adds a secret version, by the user by, while expected is still the
// active version, and returns its number. The active version stays.
func (c *Credential) Stage(by string, expected int64) (int64, error) {
	if c.Disabled {
		return 0, ErrDisabled
	}
	if expected != c.Current {
		return 0, ErrStale
	}
	c.Latest++
	c.Record(&Staged{Name: "credential.versions", Tenant: c.Tenant, By: by, Current: c.Current, Candidate: c.Latest})
	return c.Latest, nil
}

// Activate makes the staged version candidate the active one, while
// expected is still the active version. The caller authenticates the
// candidate's ciphertext before it saves the change.
func (c *Credential) Activate(by string, expected, candidate int64) error {
	if c.Disabled {
		return ErrDisabled
	}
	if expected != c.Current {
		return ErrStale
	}
	if candidate <= c.Current || candidate > c.Latest {
		return ErrCandidate
	}
	c.Current = candidate
	c.Record(&Activated{Name: "credential.activate", Tenant: c.Tenant, By: by, Current: candidate})
	return nil
}

// Destroy removes the secret of a version. The one in use stays until the
// credential is disabled. The caller refuses a version that is gone.
func (c *Credential) Destroy(by string, version int64) error {
	if version < 1 || version > c.Latest {
		return ErrVersion
	}
	if version == c.Current && !c.Disabled {
		return ErrInUse
	}
	c.Record(&Destroyed{Name: "credential.destroy", Tenant: c.Tenant, By: by, Version: version})
	return nil
}

// Disable stops every use of the credential and reports whether it
// changed: disabling a disabled credential changes nothing.
func (c *Credential) Disable(by string) bool {
	if c.Disabled {
		return false
	}
	c.Disabled = true
	c.Record(&Disabled{Name: "credential.disable", Tenant: c.Tenant, By: by, Current: c.Current})
	return true
}

// Registered records a registration by the user By, for the request key
// Request.
type Registered struct {
	writ.EventMeta
	Tenant  string
	By      string
	Request string
	Current int64
}

// Staged records that By staged the secret version Candidate while
// Current was active.
type Staged struct {
	writ.EventMeta
	Tenant    string
	By        string
	Current   int64
	Candidate int64
}

// Activated records that By made Current the active secret version.
type Activated struct {
	writ.EventMeta
	Tenant  string
	By      string
	Current int64
}

// Disabled records that By disabled the credential while Current was
// active.
type Disabled struct {
	writ.EventMeta
	Tenant  string
	By      string
	Current int64
}

// Destroyed records that By destroyed the secret of a version.
type Destroyed struct {
	writ.EventMeta
	Tenant  string
	By      string
	Version int64
}
