package application

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"time"
	"uuid"

	"github.com/luminyra/coffer/event"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
)

// digestOf identifies what an invocation does. An approval is for a digest,
// and a request key keeps the one it was first used with.
func digestOf(a Action, credential string, params ActionParams) string {
	data, _ := json.Marshal([]any{"coffer/invocation/v1", a.Name(), a.Version(), credential, jsontext.Value(params.Canonical())})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// SubmitInvocation records a call, or continues the one with its key, and
// claims it if it may run now.
type SubmitInvocation struct {
	Caller   domain.Caller
	Key      string
	Action   Action
	Params   ActionParams
	Permit   domain.Permit
	Approver string
}

// Claimed is an invocation and, when it is this call that must perform it,
// the opened secret.
type Claimed struct {
	ID, Tenant, Secret string
	Entry              domain.AuditEntry
}

func (c Claimed) raise(ctx context.Context, name string, outcome domain.AuditOutcome, reason string) {
	e := c.Entry
	e.Action, e.Outcome, e.Reason = name, outcome, reason
	raiseAudit(ctx, e)
}

type submitHandler struct{ s *Service }

func (h submitHandler) Handle(ctx context.Context, in SubmitInvocation) (Claimed, error) {
	c, p := in.Caller, in.Permit
	// Lock order: credential -> grant -> invocation.
	cred, err := h.s.store.LockAndLoadCredential(ctx, p.Credential, c.Tenant)
	if err != nil {
		return Claimed{}, inForceOr(err)
	}
	if err := h.s.store.LockGrantForSubmit(ctx, p.ID, c.Tenant, c.ID); err != nil {
		return Claimed{}, inForceOr(err)
	}
	if err := h.s.store.VerifyGrantInForce(ctx, p.ID, p.Credential, in.Action.Name(), in.Action.Version()); err != nil {
		return Claimed{}, inForceOr(err)
	}

	out := Claimed{ID: uuid.NewV7().String(), Tenant: c.Tenant}
	digest := digestOf(in.Action, p.Credential, in.Params)
	state, started := coffersdk.StatePending, true
	if p.Approval {
		state, started = coffersdk.StateWaiting, false
	}
	created, err := h.s.store.InsertInvocation(ctx, NewInvocation{
		ID:            out.ID,
		Tenant:        c.Tenant,
		Actor:         c.ID,
		ActorName:     c.Name,
		ActorOwner:    c.Owner,
		RequestID:     in.Key,
		Action:        in.Action.Name(),
		ActionVersion: in.Action.Version(),
		Effect:        string(in.Action.Effect()),
		Credential:    p.Credential,
		Version:       cred.Current,
		GrantID:       p.ID,
		Grantor:       p.Grantor,
		Params:        string(in.Params.Canonical()),
		Digest:        digest,
		State:         state,
		Started:       started,
	})
	if err != nil {
		return Claimed{}, err
	}
	reason := "new"
	if !created {
		old, err := h.s.store.LockInvocationByRequest(ctx, c.Tenant, c.ID, in.Key)
		if err != nil {
			return Claimed{}, err
		}
		out.ID = old.ID
		if old.Digest != digest {
			return Claimed{}, domain.Refuse(coffersdk.ErrConflict, "this request ID was used for something else; use a new one")
		}
		if old.State != coffersdk.StateWaiting && old.State != coffersdk.StateApproved {
			return out, nil
		}
		same := old.Grant == p.ID && old.Version == cred.Current && old.Usable
		switch {
		case !p.Approval:
			reason = "approval_not_needed"
		case old.State == coffersdk.StateApproved && same && old.Approver != "" && old.Approver == in.Approver:
			reason = "approved"
		case old.State == coffersdk.StateWaiting && same:
			return out, nil
		default:
			reason = "asked_again"
			state = coffersdk.StateWaiting
		}
		if reason != "asked_again" {
			state = coffersdk.StatePending
		}
		if err := h.s.store.UpdateInvocationForSubmit(ctx, out.ID, state, cred.Current, p.ID, p.Grantor, c.Owner, string(in.Params.Canonical())); err != nil {
			return Claimed{}, err
		}
	}

	out.Entry = domain.AuditEntry{
		Stream:           c.Tenant,
		ActorKind:        domain.CallerActorKind(c),
		ActorID:          c.ID,
		OnBehalfOfUserID: p.Grantor,
		ResourceType:     "invocation",
		ResourceID:       out.ID,
		RequestID:        in.Key,
		Attrs: map[string]any{
			"action":         in.Action.Name(),
			"action_version": in.Action.Version(),
			"credential_id":  p.Credential,
			"version":        cred.Current,
			"grant_id":       p.ID,
			"scope":          scopeOf(in.Action, in.Params),
			"digest":         digest,
		},
	}
	if state == coffersdk.StateWaiting {
		if err := h.wait(ctx, in, out.ID); err != nil {
			return Claimed{}, err
		}
		out.raise(ctx, "invocation.request", domain.OutcomePending, reason)
		return out, nil
	}
	if err := h.s.budget(p.Credential); err != nil {
		return Claimed{}, err
	}
	if err := h.s.store.TouchCredentialLastUsed(ctx, p.Credential); err != nil {
		return Claimed{}, err
	}
	out.Secret, err = h.s.openSecret(ctx, cred, cred.Current)
	if err != nil {
		return Claimed{}, err
	}
	if reason == "approved" {
		out.Entry.Attrs["approver"] = in.Approver
	}
	out.raise(ctx, "invocation.claim", domain.OutcomePending, reason)
	return out, nil
}

func (h submitHandler) wait(ctx context.Context, in SubmitInvocation, id string) error {
	n, err := h.s.store.CountOpenApprovals(ctx, in.Caller.Tenant, in.Caller.ID, id)
	if err != nil {
		return err
	}
	if n >= domain.MaxWaiting {
		return domain.Refuse(coffersdk.ErrLimited, "%d invocations are waiting for approval; wait for a decision", n)
	}
	if err := h.s.store.UpsertApproval(ctx, id, int64(domain.WaitingTime/time.Second), in.Permit.ExpiresAt); err != nil {
		return err
	}
	return h.s.tellApproval(ctx, event.ApprovalRequested, id)
}

func inForceOr(err error) error {
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrNotInForce
	}
	return err
}

// perform sends the claimed request and records the answer.
func (s *Service) perform(ctx context.Context, c Claimed, a Action, params ActionParams) error {
	ctx = context.WithoutCancel(ctx)
	outcome := s.actions.Do(ctx, a, params, c.Secret)
	c.Secret = ""
	if outcome.Wait > 0 {
		s.paused.Store(c.Entry.Attrs["credential_id"], time.Now().Add(outcome.Wait))
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := s.cmd.finish.Handle(ctx, FinishInvocation{Claim: c, Outcome: outcome})
	return err
}

// FinishInvocation records what became of a claimed invocation.
type FinishInvocation struct {
	Claim   Claimed
	Outcome domain.ActionOutcome
}

type finishHandler struct{ s *Service }

func (h finishHandler) Handle(ctx context.Context, in FinishInvocation) (struct{}, error) {
	o := in.Outcome
	gone, err := h.s.store.IsDeletedPrincipal(ctx, domain.AppOf(in.Claim.Tenant), in.Claim.Entry.ActorID)
	if err != nil {
		return struct{}{}, err
	}
	var result *string
	if o.State == domain.ActionSuccess && o.Result != nil && !gone {
		sealed := h.s.sealer.SealResult(in.Claim.Tenant, in.Claim.ID, string(o.Result))
		result = &sealed
	}
	updated, err := h.s.store.FinishInvocation(ctx, in.Claim.ID, string(o.State), o.Reason, o.Status, o.UpstreamID, result, int64(h.s.retention.Results/time.Second))
	if err != nil {
		return struct{}{}, err
	}
	if !updated {
		return struct{}{}, errors.New("the invocation is no longer pending")
	}
	outcome := map[domain.ActionState]domain.AuditOutcome{
		domain.ActionSuccess: domain.OutcomeSuccess,
		domain.ActionFailed:  domain.OutcomeFailed,
		domain.ActionUnknown: domain.OutcomePending,
	}[o.State]
	in.Claim.Entry.Attrs["status"] = o.Status
	in.Claim.Entry.Attrs["upstream_id"] = o.UpstreamID
	in.Claim.raise(ctx, "invocation.finish", outcome, cmp.Or(o.Reason, string(o.State)))
	return struct{}{}, nil
}
