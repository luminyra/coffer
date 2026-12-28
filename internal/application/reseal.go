package application

import (
	"context"

	"github.com/luminyra/coffer/internal/domain"
)

// ResealValue replaces a ciphertext with one sealed under the primary key,
// unless it changed since it was read. Version zero is an invocation result;
// any positive version is a credential secret, which is audited.
type ResealValue struct {
	ID, Tenant     string
	Version        int64
	Stored, Sealed string
}

type resealHandler struct{ s *Service }

func (h resealHandler) Handle(ctx context.Context, in ResealValue) (bool, error) {
	var (
		updated bool
		err     error
	)
	if in.Version > 0 {
		updated, err = h.s.store.ResealCredentialVersion(ctx, in.ID, in.Version, in.Stored, in.Sealed)
	} else {
		updated, err = h.s.store.ResealInvocationResult(ctx, in.ID, in.Stored, in.Sealed)
	}
	if err != nil || !updated {
		return false, err
	}
	if in.Version > 0 {
		raiseAudit(ctx, domain.AuditEntry{
			ActorKind:    domain.ActorSystem,
			ActorID:      "rekey",
			Stream:       in.Tenant,
			Action:       "credential.rekey",
			ResourceType: "credential",
			ResourceID:   in.ID,
			Outcome:      domain.OutcomeSuccess,
			Attrs:        map[string]any{"version": in.Version},
		})
	}
	return true, nil
}
