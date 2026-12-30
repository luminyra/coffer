package application

import (
	"bytes"
	"context"
	"time"
	"uuid"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

func (s *Service) grantOf(ctx context.Context, c domain.Caller, key string, digest []byte) (string, error) {
	match, ok, err := s.store.FindGrantByRequest(ctx, c.Tenant, c.ID, key)
	if err != nil || !ok {
		return "", err
	}
	if !bytes.Equal(match.RequestDigest, digest) {
		return "", domain.ErrKeyReused
	}
	return match.ID, nil
}

// MakeGrant stores a grant whose parts were checked. Repeating it with the
// same key returns the ID of the first.
type MakeGrant struct {
	Caller                           domain.Caller
	Key                              string
	Digest                           []byte
	Subject, SubjectName, Credential string
	Action                           Action
	Constraints                      domain.Constraints
	Approval                         bool
	Expires                          time.Time
}

type grantHandler struct{ s *Service }

func (h grantHandler) Handle(ctx context.Context, in MakeGrant) (string, error) {
	if err := h.s.notDeleted(ctx, in.Caller.Tenant, in.Subject, in.Caller.ID); err != nil {
		return "", err
	}
	c, err := h.s.store.LockAndLoadCredential(ctx, in.Credential, in.Caller.Tenant)
	if err != nil {
		return "", err
	}
	if c.Disabled {
		return "", domain.Refuse(coffersdk.ErrConflict, "the credential is disabled")
	}
	id := uuid.NewV7().String()
	created, err := h.s.store.InsertGrant(ctx, NewGrant{
		ID:            id,
		Tenant:        in.Caller.Tenant,
		Subject:       in.Subject,
		SubjectName:   in.SubjectName,
		Grantor:       in.Caller.ID,
		RequestID:     in.Key,
		RequestDigest: in.Digest,
		Credential:    in.Credential,
		Action:        in.Action.Name(),
		ActionVersion: in.Action.Version(),
		Constraints:   in.Constraints,
		Approval:      in.Approval,
		ExpiresAt:     in.Expires,
	})
	if err != nil {
		return "", err
	}
	if !created {
		return h.s.grantOf(ctx, in.Caller, in.Key, in.Digest)
	}
	entry := domain.ManagerAuditEntry(in.Caller, "grant.create", "grant", id, map[string]any{
		"subject":        in.Subject,
		"credential_id":  in.Credential,
		"action":         in.Action.Name(),
		"action_version": in.Action.Version(),
		"constraints":    in.Constraints,
		"approval":       in.Approval,
		"expires_at":     in.Expires.UTC(),
	})
	entry.RequestID = in.Key
	raiseAudit(ctx, entry)
	return id, nil
}

// RevokeGrant ends a grant at once: what waits for approval under it can no
// longer run. Revoking a revoked grant changes and audits nothing.
type RevokeGrant struct {
	Caller domain.Caller
	ID     string
}

type revokeHandler struct{ s *Service }

func (h revokeHandler) Handle(ctx context.Context, in RevokeGrant) (struct{}, error) {
	revoked, err := h.s.store.LockAndRevokeGrant(ctx, in.ID, in.Caller.Tenant, in.Caller.ID)
	if err != nil || !revoked {
		return struct{}{}, err
	}
	raiseAudit(ctx, domain.ManagerAuditEntry(in.Caller, "grant.revoke", "grant", in.ID, nil))
	return struct{}{}, nil
}
