package coffer

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/wake"
)

// Retention is how long coffer keeps what invocations carry. The record
// that an invocation took place, and its request ID, stay.
type Retention struct {
	// Results is how long results stay, sealed, for their callers.
	Results time.Duration
	// Params is how long parameters stay, such as the text of a comment.
	Params time.Duration
}

// lostAfter is how long an invocation may be pending. The engine gives up
// on a request well before.
const lostAfter = time.Minute

// Sweep settles the invocations whose process ended before it recorded the
// answer: a write is unknown from then on, and a read failed. It returns
// how many. An answer that is recorded later still replaces that.
func (s *Server) Sweep(ctx context.Context) (int, error) {
	return s.cmd.sweep.Handle(ctx, sweepPending{})
}

type sweepPending struct{}

type sweep struct{ s *Server }

func (h sweep) Handle(ctx context.Context, _ sweepPending) (int, error) {
	rows, err := h.s.db.List[struct{ ID, Tenant, Request, State, Action string }](ctx, `WITH lost AS (
  SELECT id FROM invocations WHERE state = 'pending' AND started_at < clock_timestamp() - @seconds * interval '1 second'
  ORDER BY tenant, id LIMIT 100 FOR UPDATE SKIP LOCKED), settled AS (
  UPDATE invocations i SET state = CASE effect WHEN 'write' THEN 'unknown' ELSE 'failed' END, reason = 'interrupted', finished_at = clock_timestamp()
  FROM lost WHERE i.id = lost.id RETURNING i.id::text, i.tenant, i.request_id AS request, i.state, i.action)
  SELECT * FROM settled ORDER BY tenant, id`, cask.Args{"seconds": int64(lostAfter / time.Second)})
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		outcome := wake.Failed
		if r.State == "unknown" {
			outcome = wake.Pending
		}
		raise(ctx, wake.Event{Stream: r.Tenant, Actor: wake.SystemActor("sweep"), Action: "invocation.finish", Outcome: outcome, Reason: "interrupted",
			Resource: wake.Resource{Type: "invocation", ID: r.ID}, RequestID: r.Request, Attrs: map[string]any{"action": r.Action}})
	}
	return len(rows), nil
}

// Clean removes the results and parameters whose time is over, in batches.
func (s *Server) Clean(ctx context.Context) (results, params int64, err error) {
	batches := func(query string, args cask.Args) (total int64, err error) {
		for {
			done, err := s.db.Exec(ctx, query, args)
			if err != nil {
				return total, err
			}
			n, err := done.RowsAffected()
			total += n
			if err != nil || n < 1000 {
				return total, err
			}
		}
	}
	results, err = batches(`UPDATE invocations SET result = NULL WHERE id IN (
  SELECT id FROM invocations WHERE result IS NOT NULL AND result_expires_at <= clock_timestamp() LIMIT 1000)`, nil)
	if err != nil {
		return results, 0, err
	}
	// The parameters of an invocation that waits, or that was approved and
	// has not run, are what a manager decides about. They stay until the time
	// is over since its approval ran out: a caller who repeats the call
	// brings them again. The lock keeps that call and this one apart.
	age := cask.Args{"seconds": int64(s.retention.Params / time.Second)}
	params, err = batches(`UPDATE invocations SET params = NULL WHERE id IN (
  SELECT id FROM invocations WHERE params IS NOT NULL AND state NOT IN ('pending', 'waiting', 'approved')
  AND created_at <= clock_timestamp() - @seconds * interval '1 second' LIMIT 1000)`, age)
	if err != nil {
		return results, params, err
	}
	lapsed, err := batches(`WITH lapsed AS (
  SELECT i.id FROM invocations i JOIN approvals a ON a.invocation = i.id WHERE i.params IS NOT NULL AND i.state IN ('waiting', 'approved')
  AND a.expires_at <= clock_timestamp() - @seconds * interval '1 second' LIMIT 1000 FOR UPDATE SKIP LOCKED)
  UPDATE invocations i SET params = NULL FROM lapsed WHERE i.id = lapsed.id`, age)
	return results, params + lapsed, err
}

// VerifyAudit checks the hash chain of every tenant's audit, also of one
// whose events are all gone, and returns the number of events. It logs each
// chain's last hash: someone who can change the database can replace a whole
// chain, and only a hash that was kept elsewhere, such as in the log, shows
// it.
func (s *Server) VerifyAudit(ctx context.Context) (int64, error) {
	streams, err := s.audit.Streams(ctx)
	if err != nil {
		return 0, err
	}
	var total int64
	var broken []error
	for _, stream := range streams {
		report, err := s.audit.Verify(ctx, stream)
		if err != nil {
			slog.ErrorContext(ctx, "audit chain does not verify", slog.String("tenant", stream), slog.Any("error", err))
			broken = append(broken, fmt.Errorf("%s: %w", stream, err))
			continue
		}
		total += report.Checked
		slog.InfoContext(ctx, "audit chain verified", slog.String("tenant", stream), slog.Int64("events", report.Checked),
			slog.Int64("seq", report.Head.Seq), slog.String("hash", report.Head.Hash))
	}
	return total, errors.Join(broken...)
}
