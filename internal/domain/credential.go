// Package domain holds coffer's credential aggregate: the rules for
// registering, rotating, activating and disabling a credential, and the
// events those changes record. It knows nothing of SQL, Ward or secrets:
// the application layer seals and opens the versions.
package domain

import (
	"fmt"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/writ"
)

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
)

// Credential is a registered credential of a tenant. Its Root carries its
// ID and the events its changes record; the store locks the credential
// for a change, so it keeps no revision. Current and Latest are the
// versions of the secret itself.
type Credential struct {
	writ.Root
	Tenant string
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

// Register returns a new credential whose first secret version is active.
func Register(id, tenant, creator, registration string, fingerprint []byte) *Credential {
	c := &Credential{
		Root: writ.NewRoot(id), Tenant: tenant, Creator: creator, Registration: registration,
		Fingerprint: fingerprint, Current: 1, Latest: 1,
	}
	c.Record(&Registered{Name: "credential.register", Tenant: tenant, By: creator, Request: registration, Current: 1})
	return c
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
