// Package identity adapts Ward's authz identity service to coffer's application ports.
package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/conc"
	"github.com/luminyra/memo"
	"github.com/luminyra/ward/authz"
)

// Provider is the external Ward identity lookup interface (*authz.Client satisfies it).
type Provider interface {
	Principals(ctx context.Context, token string, ids ...string) (authz.Principals, error)
}

var _ Provider = (*authz.Client)(nil)

// Adapter translates between Ward's authz types/errors and coffer's domain types.
type Adapter struct {
	Provider Provider
}

var _ application.Identity = (*Adapter)(nil)

// Principals queries the underlying Provider and maps the result and errors to domain types.
func (a *Adapter) Principals(ctx context.Context, token string, ids ...string) (application.Principals, error) {
	known, err := a.Provider.Principals(ctx, token, ids...)
	if err != nil {
		return application.Principals{}, mapError(err)
	}
	out := application.Principals{
		Caller:     FromAuthz(known.Caller),
		Principals: make(map[string]domain.Principal, len(known.Principals)),
	}
	for id, p := range known.Principals {
		out.Principals[id] = FromAuthz(p)
	}
	return out, nil
}

func mapError(err error) error {
	switch {
	case errors.Is(err, authz.ErrDenied):
		return fmt.Errorf("%w: %w", coffersdk.ErrDenied, err)
	case errors.Is(err, authz.ErrInvalid):
		return fmt.Errorf("%w: %w", coffersdk.ErrInvalid, err)
	case errors.Is(err, authz.ErrRateLimited):
		return fmt.Errorf("%w: %w", coffersdk.ErrLimited, err)
	default:
		return err
	}
}

// FromAuthz converts an authz.Principal into a domain.Principal.
func FromAuthz(p authz.Principal) domain.Principal {
	return domain.Principal{
		ID:          p.ID,
		Kind:        p.Kind,
		Name:        p.Name,
		App:         p.App,
		Org:         p.Org,
		Owner:       p.Owner,
		OwnerActive: p.OwnerActive,
		MachineKind: p.MachineKind,
		Active:      p.Active,
		Manager:     p.Manager,
		Agent:       p.Agent,
	}
}

// ToAuthz converts a domain.Principal back into an authz.Principal.
func ToAuthz(p domain.Principal) authz.Principal {
	return authz.Principal{
		ID:          p.ID,
		Kind:        p.Kind,
		Name:        p.Name,
		App:         p.App,
		Org:         p.Org,
		Owner:       p.Owner,
		OwnerActive: p.OwnerActive,
		MachineKind: p.MachineKind,
		Active:      p.Active,
		Manager:     p.Manager,
		Agent:       p.Agent,
	}
}

// ReadersKept is how long what ward said about the holder of a token does for
// GET /v1/me and the lists and pages of managers.
const ReadersKept = 2 * time.Second

// ReaderCache caches read-only caller lookups keyed by the SHA-256 hash of
// the token, without retaining the token itself in memory.
type ReaderCache struct {
	identify func(context.Context, string) (domain.Caller, error)
	kept     *memo.Cache[[sha256.Size]byte, domain.Caller]
	asking   conc.Singleflight[[sha256.Size]byte, domain.Caller]
}

var _ application.ReaderCache = (*ReaderCache)(nil)

// NewReaderCache creates a ReaderCache backed by identify.
func NewReaderCache(identify func(context.Context, string) (domain.Caller, error)) (*ReaderCache, error) {
	kept, err := memo.New(memo.Config[[sha256.Size]byte, domain.Caller]{Capacity: 1000, TTL: ReadersKept})
	return &ReaderCache{identify: identify, kept: kept}, err
}

// Get returns the caller that token belongs to, coalescing concurrent lookups.
func (r *ReaderCache) Get(ctx context.Context, token string) (domain.Caller, error) {
	key := sha256.Sum256([]byte(token))
	c, ok := r.kept.Peek(key)
	if !ok {
		var err error
		c, err = r.asking.Do(ctx, key, func(ctx context.Context) (domain.Caller, error) {
			if c, ok := r.kept.Peek(key); ok {
				return c, nil
			}
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			c, err := r.identify(ctx, token)
			if err != nil {
				return domain.Caller{}, err
			}
			c.Token = ""
			r.kept.Set(key, c)
			return c, nil
		})
		if err != nil {
			return domain.Caller{}, err
		}
	}
	c.Token = token
	return c, nil
}

// Kept exposes the underlying memo cache for inspection in white-box tests.
func (r *ReaderCache) Kept() *memo.Cache[[sha256.Size]byte, domain.Caller] { return r.kept }
