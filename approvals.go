package coffer

import (
	"context"
	"strings"
	"time"
	"uuid"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/event"
	"github.com/luminyra/writ"
)

// tellApproval records, in the transaction of the command that ctx belongs
// to, that the approval of an invocation changed, for others to be told. It
// reads what they learn from the rows as the command left them: names and
// IDs, and nothing that the caller or a manager wrote.
func (s *Server) tellApproval(ctx context.Context, t event.Type, id string) error {
	r, err := s.db.Get[struct {
		Tenant, Actor, ActorOwner, Grantor, Action, Effect, Credential, CredentialName string
		RequestedAt, ExpiresAt, Now                                                    time.Time
		DecidedBy                                                                      string
		DecidedAt                                                                      cask.Time
	}](ctx, `SELECT i.tenant, i.actor, i.actor_owner, i.grantor, i.action, i.effect, c.id::text AS credential, c.name AS credential_name,
  a.requested_at, a.expires_at, clock_timestamp() AS now, COALESCE(a.decided_by, '') AS decided_by, a.decided_at
  FROM invocations i JOIN approvals a ON a.invocation = i.id JOIN credentials c ON c.id = i.credential WHERE i.id = @id`, cask.Args{"id": id})
	if err != nil {
		return err
	}
	app, org := appOf(r.Tenant), ""
	if rest, ok := strings.CutPrefix(r.Tenant, app+"/org/"); ok {
		org = rest
	}
	data := event.ApprovalData{
		AppID: app, UserID: r.Actor, OwnerID: r.ActorOwner, OrganizationID: org, InvocationID: id, Action: r.Action, Effect: r.Effect,
		CredentialID: r.Credential, CredentialName: r.CredentialName, GrantorID: r.Grantor,
		RequestTime: r.RequestedAt.UTC(), ExpireTime: r.ExpiresAt.UTC(), DeciderID: r.DecidedBy, URL: s.approvalURL(id),
	}
	// When it happened is by the database's clock, like the times in data.
	at := data.RequestTime
	switch {
	case t == event.ApprovalCanceled:
		// It is deleted next: there is nothing left to look at.
		data.URL, at = "", r.Now.UTC()
	case t == event.ApprovalExpired:
		at = data.ExpireTime
	case t != event.ApprovalRequested:
		at = r.DecidedAt.Time.UTC()
	}
	if !r.DecidedAt.Time.IsZero() {
		data.DecideTime = r.DecidedAt.Time.UTC()
	}
	writ.Raise(ctx, &approvalChanged{Name: string(t), Aggregate: id, At: at, id: uuid.NewV7().String(), typ: t, data: data})
	return nil
}

// appOf returns the app of a tenant.
func appOf(tenant string) string {
	app, _, _ := strings.Cut(tenant, "/")
	return app
}

// LapseApprovals tells others of the requests and approvals whose time ran
// out, each once, and returns how many it looked at. Nothing else changes:
// what ran out was void from that moment.
func (s *Server) LapseApprovals(ctx context.Context) (int, error) {
	var total int
	for {
		n, err := s.cmd.lapse.Handle(ctx, lapseApprovals{})
		total += n
		if err != nil || n < lapseBatch {
			return total, err
		}
	}
}

const lapseBatch = 100

type lapseApprovals struct{}

type lapse struct{ s *Server }

// Handle marks a batch. The invocation is locked first, as every other
// change does, and the approval is looked at again when it is marked: its
// caller may have asked anew in between. Those that were used, denied or
// settled otherwise are marked without a word.
func (h lapse) Handle(ctx context.Context, _ lapseApprovals) (int, error) {
	rows, err := h.s.db.List[struct {
		ID   string
		Open bool
	}](ctx, `WITH due AS (
  SELECT i.id, i.state IN ('waiting', 'approved') AS open FROM approvals a JOIN invocations i ON i.id = a.invocation
  WHERE a.lapsed_at IS NULL AND a.expires_at <= clock_timestamp() ORDER BY a.expires_at LIMIT @batch FOR UPDATE OF i SKIP LOCKED)
  UPDATE approvals a SET lapsed_at = clock_timestamp() FROM due
  WHERE a.invocation = due.id AND a.lapsed_at IS NULL AND a.expires_at <= clock_timestamp() RETURNING due.id::text, due.open`, cask.Args{"batch": lapseBatch})
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		if !r.Open {
			continue
		}
		if err := h.s.tellApproval(ctx, event.ApprovalExpired, r.ID); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}
