package application

import (
	"context"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"uuid"

	"github.com/luminyra/coffer/event"
	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/writ"
)

// Coffer's writes are writ commands, each in a file of its own: an input,
// which validates itself before any I/O when it can, and a handler. They
// are built once, in the same layers, outermost first:
//
//	layers...                                        // the caller's, such as otelwrit's middleware
//	writ.Log(logger, writ.RefusedWhen(IsRefused))    // refusals at info, failures at error
//	writ.Validate()                                  // the input's Validate
//	commit                                           // one transaction, with its audit and outbound event sinks
//
// Reads are not commands: they live in Queries (queries.go) with no writ.Query.
type commands struct {
	register  writ.Command[RegisterCredential, coffersdk.Credential]
	rotate    writ.Command[RotateCredential, coffersdk.Credential]
	activate  writ.Command[ActivateCredential, coffersdk.Credential]
	disable   writ.Command[DisableCredential, coffersdk.Credential]
	destroy   writ.Command[DestroyVersion, coffersdk.Credential]
	grant     writ.Command[MakeGrant, string]
	revoke    writ.Command[RevokeGrant, struct{}]
	submit    writ.Command[SubmitInvocation, Claimed]
	finish    writ.Command[FinishInvocation, struct{}]
	decide    writ.Command[DecideInvocation, coffersdk.Invocation]
	resolve   writ.Command[ResolveInvocation, coffersdk.Invocation]
	sweep     writ.Command[SweepPending, int]
	reseal    writ.Command[ResealValue, bool]
	lapse     writ.Command[LapseApprovals, int]
	forget    writ.Command[DeletePrincipal, int]
	forgetApp writ.Command[DeleteApp, int]
}

func (s *Service) buildCommands(layers []writ.Layer, commit writ.Layer) {
	chain := append(slices.Clone(layers),
		writ.Log(slog.Default(), writ.RefusedWhen(domain.IsRefused)),
		writ.Validate(),
	)
	if commit != nil {
		chain = append(chain, commit)
	}
	s.cmd = commands{
		register:  writ.NewCommand("credentials.Register", registerHandler{s}, chain...),
		rotate:    writ.NewCommand("credentials.Rotate", rotateHandler{s}, chain...),
		activate:  writ.NewCommand("credentials.Activate", activateHandler{s}, chain...),
		disable:   writ.NewCommand("credentials.Disable", disableHandler{s}, chain...),
		destroy:   writ.NewCommand("credentials.Destroy", destroyHandler{s}, chain...),
		grant:     writ.NewCommand("grants.Create", grantHandler{s}, chain...),
		revoke:    writ.NewCommand("grants.Revoke", revokeHandler{s}, chain...),
		submit:    writ.NewCommand("invocations.Submit", submitHandler{s}, chain...),
		finish:    writ.NewCommand("invocations.Finish", finishHandler{s}, chain...),
		decide:    writ.NewCommand("invocations.Decide", decideHandler{s}, chain...),
		resolve:   writ.NewCommand("invocations.Resolve", resolveHandler{s}, chain...),
		sweep:     writ.NewCommand("invocations.Sweep", sweepHandler{s}, chain...),
		reseal:    writ.NewCommand("credentials.Reseal", resealHandler{s}, chain...),
		lapse:     writ.NewCommand("approvals.Lapse", lapseHandler{s}, chain...),
		forget:    writ.NewCommand("principals.Delete", forgetHandler{s}, chain...),
		forgetApp: writ.NewCommand("apps.Delete", forgetAppHandler{s}, chain...),
	}
}

// raiseAudit records an audit event in the transaction of the command that ctx belongs to.
func raiseAudit(ctx context.Context, e domain.AuditEntry) {
	writ.Raise(ctx, &domain.AuditRecorded{
		Name: e.Action, Aggregate: e.ResourceID,
		Entry: e,
	})
}

// approvalURL is where a manager decides about an invocation, empty when
// coffer does not know its console.
func (s *Service) approvalURL(id string) string {
	if s.consoleURL == "" {
		return ""
	}
	return s.consoleURL + "/#/coffer/approvals/" + url.PathEscape(id)
}

// tellApproval reads the current approval state and raises an ApprovalChanged domain event.
func (s *Service) tellApproval(ctx context.Context, t event.Type, id string) error {
	r, err := s.store.GetApprovalEventRecord(ctx, id)
	if err != nil {
		return err
	}
	s.raiseApprovalChanged(ctx, t, r)
	return nil
}

// raiseApprovalChanged builds and raises an ApprovalChanged domain event from r.
func (s *Service) raiseApprovalChanged(ctx context.Context, t event.Type, r ApprovalEventRecord) {
	app, org := domain.AppOf(r.Tenant), ""
	if rest, ok := strings.CutPrefix(r.Tenant, app+"/org/"); ok {
		org = rest
	}
	data := event.ApprovalData{
		AppID:          app,
		UserID:         r.Actor,
		OwnerID:        r.ActorOwner,
		OrganizationID: org,
		InvocationID:   r.ID,
		Action:         r.Action,
		Effect:         r.Effect,
		CredentialID:   r.Credential,
		CredentialName: r.CredentialName,
		GrantorID:      r.Grantor,
		RequestTime:    r.RequestedAt.UTC(),
		ExpireTime:     r.ExpiresAt.UTC(),
		DeciderID:      r.DecidedBy,
		URL:            s.approvalURL(r.ID),
	}
	at := data.RequestTime
	switch {
	case t == event.ApprovalCanceled:
		// It is deleted next: there is nothing left to look at.
		data.URL, at = "", r.Now.UTC()
	case t == event.ApprovalExpired:
		at = data.ExpireTime
	case t != event.ApprovalRequested:
		at = r.DecidedAt.UTC()
	}
	if !r.DecidedAt.IsZero() {
		data.DecideTime = r.DecidedAt.UTC()
	}
	writ.Raise(ctx, &domain.ApprovalChanged{
		Name: string(t), Aggregate: r.ID, At: at,
		ID:   uuid.NewV7().String(),
		Type: t,
		Data: data,
	})
}
