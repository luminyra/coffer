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
	"github.com/luminyra/writ/writsql"
)

// Coffer's writes are writ commands, each in a file of its own: an input,
// which validates itself before any I/O when it can, and a handler. They
// are built once, in the same layers, outermost first:
//
//	layers...                                  // the caller's, such as otelwrit's middleware
//	writ.Log(logger, writ.RefusedWhen(refused)) // refusals at info, failures at error
//	writ.Validate()                            // the input's Validate
//	writsql.CommitTo(db, s.auditSink)          // one transaction, with its audit events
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
// What Ward decides stays outside the commands: Ward is asked before a
// command runs, and a refused invocation is audited outside any
// transaction, as is an invocation whose claim fails, since the claim's
// transaction rolls back.
type commands struct {
	register writ.Command[registerCredential, coffersdk.Metadata]
	rotate   writ.Command[rotateCredential, coffersdk.Metadata]
	activate writ.Command[activateCredential, coffersdk.Metadata]
	disable  writ.Command[disableCredential, coffersdk.Metadata]
	approve  writ.Command[approveInvocation, coffersdk.Approval]
	claim    writ.Command[claimOperation, string]
	finish   writ.Command[finishOperation, struct{}]
	resolve  writ.Command[resolveOperation, struct{}]
	reseal   writ.Command[resealVersion, bool]
}

func (s *Server) buildCommands(layers []writ.Layer) {
	chain := append(slices.Clone(layers),
		writ.Log(slog.Default(), writ.RefusedWhen(refused)),
		writ.Validate(),
		writsql.CommitTo(s.db, s.auditSink),
	)
	s.cmd = commands{
		register: writ.NewCommand("credentials.Register", register{s}, chain...),
		rotate:   writ.NewCommand("credentials.Rotate", rotate{s}, chain...),
		activate: writ.NewCommand("credentials.Activate", activate{s}, chain...),
		disable:  writ.NewCommand("credentials.Disable", disable{s}, chain...),
		approve:  writ.NewCommand("credentials.Approve", approve{s}, chain...),
		claim:    writ.NewCommand("operations.Claim", claim{s}, chain...),
		finish:   writ.NewCommand("operations.Finish", finish{s}, chain...),
		resolve:  writ.NewCommand("operations.Resolve", resolve{s}, chain...),
		reseal:   writ.NewCommand("credentials.Reseal", reseal{s}, chain...),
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
	credential := wake.Resource{Type: "credential", ID: e.AggregateID()}
	change := func(tenant, by, request string, version, candidate int64) wake.Event {
		return wake.Event{Stream: tenant, Actor: wake.UserActor(by), Action: e.EventName(), Resource: credential,
			Outcome: wake.Success, RequestID: request, Attrs: map[string]any{"version": version, "candidate": candidate}}
	}
	switch e := e.(type) {
	case *domain.Registered:
		return change(e.Tenant, e.By, e.Request, e.Current, 0), true
	case *domain.Staged:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, e.Candidate), true
	case *domain.Activated:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, 0), true
	case *domain.Disabled:
		return change(e.Tenant, e.By, uuid.NewV7().String(), e.Current, 0), true
	case *approvalIssued:
		return change(e.Tenant, e.By, e.Request, 0, 0), true
	case *operationReviewed:
		return wake.Event{Stream: e.Tenant, Actor: wake.UserActor(e.By), Action: e.Name, Resource: credential,
			Outcome: wake.Success, RequestID: e.Request, TraceID: e.Operation, Reason: e.Finding,
			Attrs: map[string]any{"evidence_ref": e.Evidence}}, true
	case *operationAudited:
		return e.call.audit(e.Outcome, e.Reason), true
	case *versionResealed:
		return wake.Event{Actor: wake.SystemActor("rekey"), Stream: e.Tenant, Action: e.Name, Resource: credential,
			Outcome: wake.Success, Attrs: map[string]any{"version": e.Version}}, true
	}
	return wake.Event{}, false
}
