// Package ratelimit adapts resil.KeyedLimiter to application.RateLimiter.
package ratelimit

import (
	"github.com/luminyra/coffer/internal/application"
	"github.com/luminyra/resil"
)

// Limiter wraps *resil.KeyedLimiter.
type Limiter struct {
	*resil.KeyedLimiter
}

var _ application.RateLimiter = (*Limiter)(nil)

// New creates a keyed rate limiter with cfg and capacity.
func New(cfg resil.LimiterConfig, capacity int) (*Limiter, error) {
	l, err := resil.NewKeyedLimiter(cfg, capacity)
	if err != nil {
		return nil, err
	}
	return &Limiter{KeyedLimiter: l}, nil
}
