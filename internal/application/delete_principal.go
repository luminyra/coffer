package application

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/luminyra/coffer/event"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

const (
	deletedReason    = "principal_deleted"
	appDeletedReason = "app_deleted"
)

// DeletePrincipal removes what coffer keeps for a user or machine deleted by Ward.
type DeletePrincipal struct {
	App, ID string
	At      time.Time
}

func (in DeletePrincipal) Validate() error {
	if in.App == "" || in.ID == "" {
		return domain.Refuse(coffersdk.ErrInvalid, "an app and an ID are required")
	}
	return nil
}

// DeleteApp removes what coffer keeps for an app deleted by Ward.
type DeleteApp struct {
	App string
	At  time.Time
}

func (in DeleteApp) Validate() error {
	if in.App == "" {
		return domain.Refuse(coffersdk.ErrInvalid, "an app is required")
	}
	return nil
}

type forgetHandler struct{ s *Service }

func (h forgetHandler) Handle(ctx context.Context, in DeletePrincipal) (int, error) {
	return h.remove(ctx, in.App, in.ID, in.At, false, deletedReason, "principal", in.ID)
}

type forgetAppHandler struct{ s *Service }

func (h forgetAppHandler) Handle(ctx context.Context, in DeleteApp) (int, error) {
	return forgetHandler{h.s}.remove(ctx, in.App, "", in.At, true, appDeletedReason, "app", in.App)
}

func (h forgetHandler) remove(ctx context.Context, app, id string, at time.Time, appWide bool, reason, resultKind, resultID string) (int, error) {
	removed, err := h.s.store.RemovePrincipalData(ctx, app, id, at, appWide)
	if err != nil || !removed.Applied {
		return 0, err
	}

	var entries []domain.AuditEntry
	add := func(tenant, name, kind, rid string, attrs map[string]any) {
		entries = append(entries, domain.AuditEntry{
			Stream:       tenant,
			ActorKind:    domain.ActorService,
			ActorID:      "ward",
			Action:       name,
			ResourceType: kind,
			ResourceID:   rid,
			Outcome:      domain.OutcomeSuccess,
			Reason:       reason,
			Attrs:        attrs,
		})
	}
	for _, c := range removed.DisabledCredentials {
		add(c.Tenant, "credential.disable", "credential", c.ID, nil)
	}
	for _, v := range removed.DestroyedVersions {
		add(v.Tenant, "credential.destroy", "credential", v.ID, map[string]any{"version": v.Version})
	}
	for _, g := range removed.DeletedGrants {
		add(g.Tenant, "grant.delete", "grant", g.ID, map[string]any{"subject": g.Subject})
	}
	for _, g := range removed.RevokedGrants {
		add(g.Tenant, "grant.revoke", "grant", g.ID, map[string]any{"subject": g.Subject})
	}
	for _, a := range removed.CanceledApprovals {
		h.s.raiseApprovalChanged(ctx, event.ApprovalCanceled, a)
	}
	for _, i := range removed.DeletedInvocations {
		add(i.Tenant, "invocation.delete", "invocation", i.ID, map[string]any{"action": i.Action})
		entries[len(entries)-1].RequestID = i.Request
	}
	for _, r := range removed.ClearedResults {
		add(r.Tenant, "result.delete", resultKind, resultID, map[string]any{"count": r.Count})
	}

	// Each tenant's chain is locked when the first of its events is written.
	// One order of tenants keeps two deletions from waiting for each other.
	slices.SortStableFunc(entries, func(a, b domain.AuditEntry) int { return cmp.Compare(a.Stream, b.Stream) })
	for _, e := range entries {
		raiseAudit(ctx, e)
	}
	return len(entries), nil
}
