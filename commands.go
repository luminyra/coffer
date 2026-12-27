package coffer

import (
	"context"
	"log/slog"
	"slices"
	"uuid"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/wake"
	"github.com/luminyra/writ"
)

// Coffer's writes are writ commands, each in a file of its own: an input,
// which validates itself before any I/O when it can, and a handler. They
// are built once, in the same layers, outermost first:
//
//	layers...                                  // the caller's, such as otelwrit's middleware
//	writ.Log(logger, writ.RefusedWhen(refused)) // refusals at info, failures at error
//	writ.Validate()                            // the input's Validate
//	writ.CommitTo(db, s.auditSink, ...)        // one transaction, with its audit events and those for others
//
// A handler changes state in the transaction of its context and records
// what it did as events: the credential aggregate records its own, and the
// other commands raise theirs. When the handler succeeds, the audit sink
// writes a Wake event for each in the same transaction, so a change and its
// audit commit or roll back together. A transaction that fails to
// serialize runs the handler again.
//
// The log and the trace name the operation and the error, never the input,
// which may carry a secret; the errors of the handlers name no secret.
//
// What Ward knows stays outside the commands: Ward is asked before a
// command runs, and a refused invocation is audited outside any
// transaction.
type commands struct {
	register  writ.Command[registerCredential, coffersdk.Credential]
	rotate    writ.Command[rotateCredential, coffersdk.Credential]
	activate  writ.Command[activateCredential, coffersdk.Credential]
	disable   writ.Command[disableCredential, coffersdk.Credential]
	destroy   writ.Command[destroyVersion, coffersdk.Credential]
	grant     writ.Command[makeGrant, string]
	revoke    writ.Command[revokeGrant, struct{}]
	submit    writ.Command[submitInvocation, claimed]
	finish    writ.Command[finishInvocation, struct{}]
	decide    writ.Command[decideInvocation, coffersdk.Invocation]
	resolve   writ.Command[resolveInvocation, coffersdk.Invocation]
	sweep     writ.Command[sweepPending, int]
	reseal    writ.Command[resealValue, bool]
	lapse     writ.Command[lapseApprovals, int]
	forget    writ.Command[deletePrincipal, int]
	forgetApp writ.Command[deleteApp, int]
}

func (s *Server) buildCommands(layers []writ.Layer, events *EventOptions) {
	chain := append(slices.Clone(layers),
		writ.Log(slog.Default(), writ.RefusedWhen(refused)),
		writ.Validate(),
		writ.CommitTo(s.db, append([]writ.Sink{s.auditSink}, events.sinks(s.db)...)...),
	)
	s.cmd = commands{
		register:  writ.NewCommand("credentials.Register", register{s}, chain...),
		rotate:    writ.NewCommand("credentials.Rotate", rotate{s}, chain...),
		activate:  writ.NewCommand("credentials.Activate", activate{s}, chain...),
		disable:   writ.NewCommand("credentials.Disable", disable{s}, chain...),
		destroy:   writ.NewCommand("credentials.Destroy", destroy{s}, chain...),
		grant:     writ.NewCommand("grants.Create", grant{s}, chain...),
		revoke:    writ.NewCommand("grants.Revoke", revoke{s}, chain...),
		submit:    writ.NewCommand("invocations.Submit", submit{s}, chain...),
		finish:    writ.NewCommand("invocations.Finish", finish{s}, chain...),
		decide:    writ.NewCommand("invocations.Decide", decide{s}, chain...),
		resolve:   writ.NewCommand("invocations.Resolve", resolve{s}, chain...),
		sweep:     writ.NewCommand("invocations.Sweep", sweep{s}, chain...),
		reseal:    writ.NewCommand("credentials.Reseal", reseal{s}, chain...),
		lapse:     writ.NewCommand("approvals.Lapse", lapse{s}, chain...),
		forget:    writ.NewCommand("principals.Delete", forget{s}, chain...),
		forgetApp: writ.NewCommand("apps.Delete", forgetApp{s}, chain...),
	}
}

// refused reports whether err is the caller's doing, answered with a 4xx
// status, which writ.Log logs at info level.
func refused(err error) bool {
	status := statusOf(err)
	return status >= 400 && status < 500
}

// auditSink writes the Wake event of each event a command recorded, in the
// command's transaction.
func (s *Server) auditSink(ctx context.Context, events []writ.Event) error {
	for _, e := range events {
		record, ok := auditOf(e)
		if !ok {
			continue
		}
		if _, err := s.audit.Record(ctx, record); err != nil {
			return err
		}
	}
	return nil
}

// auditOf returns the Wake event that audits e.
func auditOf(e writ.Event) (wake.Event, bool) {
	change := func(tenant, by, request string, version, candidate int64) (wake.Event, bool) {
		return wake.Event{Stream: tenant, Actor: wake.UserActor(by), Action: e.EventName(), Resource: wake.Resource{Type: "credential", ID: e.AggregateID()},
			Outcome: wake.Success, RequestID: request, Attrs: map[string]any{"version": version, "candidate": candidate}}, true
	}
	switch e := e.(type) {
	case *domain.Registered:
		return change(e.Tenant, e.By, e.Request, e.Current, 0)
	case *domain.Staged:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, e.Candidate)
	case *domain.Activated:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, 0)
	case *domain.Disabled:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, 0)
	case *domain.Destroyed:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Version, 0)
	case *recorded:
		return e.event, true
	}
	return wake.Event{}, false
}
