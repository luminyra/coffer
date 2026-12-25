package coffer

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/event"
	"github.com/luminyra/coffer/internal/action"
	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
	"github.com/luminyra/writ"
)

const (
	// waitingTime is how long an invocation is up for approval, and
	// approvedTime how long its caller has to use the approval.
	waitingTime  = 24 * time.Hour
	approvedTime = 30 * time.Minute
	// maxWaiting is how many invocations of one caller may be waiting or
	// approved, so that an agent cannot bury the ones that matter.
	maxWaiting = 20
)

var (
	requestKey = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,100}$`)
	actionName = regexp.MustCompile(`^[a-z0-9_.-]{1,100}$`)
)

// invoke performs a call of an agent, or puts it up for approval. Calling
// again with the same key continues or returns the same invocation; the
// provider sees at most one request for it.
//
// The order matters. What the caller may do is settled before anything
// about the call is explained; ward is asked again right before the claim;
// the claim, with its audit event, is committed before the request is sent.
func (s *Server) invoke(ctx context.Context, c caller, key string, in coffersdk.Call) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	if !invokes(c.Principal) {
		return none, s.denied(ctx, c, key, in, "not_an_agent")
	}
	a := s.engine.Action(in.Action)
	if a == nil {
		return none, s.denied(ctx, c, key, in, "no_grant")
	}
	permits, err := s.permits(ctx, c, a)
	if err != nil {
		return none, err
	}
	if len(permits) == 0 {
		return none, s.denied(ctx, c, key, in, "no_grant")
	}
	if key == "" && a.Effect == action.Read {
		key = uuid.NewV7().String()
	}
	if !requestKey.MatchString(key) {
		return none, refuse(coffersdk.ErrInvalid, "a write needs a request ID of 1 to 100 letters, digits, hyphens and underscores")
	}
	params, err := a.Bind(in.Params)
	if err != nil {
		return none, err
	}

	// What an earlier call with this key used is preferred.
	prior, err := s.db.Get[struct{ Credential, Grant, Approver string }](ctx, `SELECT i.credential::text, COALESCE(i.grant_id::text, '') AS "grant",
  COALESCE(CASE WHEN a.decision = 'approved' THEN a.decided_by END, '') AS approver
  FROM invocations i LEFT JOIN approvals a ON a.invocation = i.id
  WHERE i.tenant = @tenant AND i.actor = @caller AND i.request_id = @request`, cask.Args{"tenant": c.tenant, "caller": c.ID, "request": key})
	if err != nil && !errors.Is(err, cask.ErrNotFound) {
		return none, err
	}
	permits = slices.DeleteFunc(permits, func(p permit) bool {
		return in.Credential != "" && p.CredentialName != in.Credential || !p.Constraints.V.allows(a, params)
	})
	if in.Credential == "" && slices.ContainsFunc(permits, func(p permit) bool { return p.Credential == prior.Credential }) {
		permits = slices.DeleteFunc(permits, func(p permit) bool { return p.Credential != prior.Credential })
	}
	if len(permits) == 0 {
		return none, s.denied(ctx, c, key, in, "out_of_scope")
	}
	permits, approved, err := s.vouch(ctx, c, permits, prior.Approver)
	if errors.Is(err, coffersdk.ErrDenied) || err == nil && len(permits) == 0 {
		return none, s.denied(ctx, c, key, in, "no_longer_vouched_for")
	}
	if err != nil {
		return none, err
	}
	var names []string
	for _, p := range permits {
		if !slices.Contains(names, p.CredentialName) {
			names = append(names, p.CredentialName)
		}
	}
	if len(names) > 1 {
		slices.Sort(names)
		return none, refuse(coffersdk.ErrInvalid, "several credentials fit; name one of %s", strings.Join(names, ", "))
	}
	use := permits[0]
	if use.Approval {
		if i := slices.IndexFunc(permits, func(p permit) bool { return p.ID == prior.Grant }); i >= 0 {
			use = permits[i]
		}
	}
	approver := ""
	if approved {
		approver = prior.Approver
	}

	claim, err := s.cmd.submit.Handle(ctx, submitInvocation{caller: c, key: key, action: a, params: params, permit: use, approver: approver})
	if errors.Is(err, errNotInForce) {
		return none, s.denied(ctx, c, key, in, "no_longer_in_force")
	}
	if err != nil {
		return none, err
	}
	if claim.secret != "" {
		if err := s.perform(ctx, claim, a, params); err != nil {
			return none, err
		}
	}
	return s.invocation(ctx, c, claim.id)
}

// denied audits a refused call to the caller's tenant, whose managers own
// the credentials it was after, and returns the refusal. It does not tell
// the caller which part was refused.
func (s *Server) denied(ctx context.Context, c caller, key string, in coffersdk.Call, reason string) error {
	event := wake.Event{Stream: c.tenant, Actor: c.wakeActor(), Action: "invocation.submit", Resource: wake.Resource{Type: "action", ID: "invalid"},
		Outcome: wake.Denied, Reason: reason, Attrs: map[string]any{}}
	if actionName.MatchString(in.Action) {
		event.Resource.ID = in.Action
	}
	if requestKey.MatchString(key) {
		event.RequestID = key
	}
	if credentialName.MatchString(in.Credential) {
		event.Attrs["credential_name"] = in.Credential
	}
	if a := s.engine.Action(in.Action); a != nil {
		if params, err := a.Bind(in.Params); err == nil {
			event.Attrs["scope"] = scopeOf(a, params)
		}
	}
	if _, err := s.audit.Record(ctx, event); err != nil {
		return err
	}
	return refuse(coffersdk.ErrDenied, "no such action, or no grant for it")
}

// scopeOf returns the scope parameters of a call. They are IDs, and the
// only parameters that reach the audit.
func scopeOf(a *action.Action, params action.Params) map[string]any {
	out := map[string]any{}
	for _, name := range a.Scopes() {
		out[name] = params[name]
	}
	return out
}

// digestOf identifies what an invocation does. An approval is for a digest,
// and a request key keeps the one it was first used with.
func digestOf(a *action.Action, credential string, params action.Params) string {
	data, _ := json.Marshal([]any{"coffer/invocation/v1", a.Name(), a.Version, credential, jsontext.Value(params.Canonical())})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// submitInvocation records a call, or continues the one with its key, and
// claims it if it may run now. Approver is who approved it, provided that
// they may still approve.
type submitInvocation struct {
	caller   caller
	key      string
	action   *action.Action
	params   action.Params
	permit   permit
	approver string
}

// claimed is an invocation and, when it is this call that must perform it,
// the opened secret.
type claimed struct {
	id, tenant, secret string
	event              wake.Event
}

// errNotInForce reports that the grant or credential was revoked, disabled
// or expired after it was looked up.
var errNotInForce = errors.New("the grant is no longer in force")

type submit struct{ s *Server }

// stored is the state of an invocation that a call with its key continues.
type stored struct {
	ID, State, Digest, Grant, Approver string
	Version                            int64
	Usable                             bool
}

func (h submit) Handle(ctx context.Context, in submitInvocation) (claimed, error) {
	db, c, p := h.s.db, in.caller, in.permit
	// The locks make a revocation, a rotation or a disabling come either
	// before this claim, which then sees it, or after it.
	cred, err := h.s.credentials.load(ctx, p.Credential, c.tenant)
	if err != nil {
		return claimed{}, inForceOr(err)
	}
	if _, err := db.Get[string](ctx, `SELECT id::text FROM grants WHERE id = @grant AND tenant = @tenant AND subject = @caller FOR UPDATE`, cask.Args{
		"grant": p.ID, "tenant": c.tenant, "caller": c.ID,
	}); err != nil {
		return claimed{}, inForceOr(err)
	}
	if _, err := db.Get[bool](ctx, `SELECT true FROM grants g JOIN credentials c ON c.id = g.credential
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version
  WHERE g.id = @grant AND c.id = @credential AND g.action = @action AND g.action_version = @action_version AND `+inForce, cask.Args{
		"grant": p.ID, "credential": p.Credential, "action": in.action.Name(), "action_version": in.action.Version,
	}); err != nil {
		return claimed{}, inForceOr(err)
	}

	out := claimed{id: uuid.NewV7().String(), tenant: c.tenant}
	digest := digestOf(in.action, p.Credential, in.params)
	state, started := coffersdk.StatePending, "clock_timestamp()"
	if p.Approval {
		state, started = coffersdk.StateWaiting, "NULL"
	}
	result, err := db.Exec(ctx, `INSERT INTO invocations (id, tenant, actor, actor_name, actor_owner, request_id, action, action_version, effect,
  credential, version, grant_id, grantor, params, digest, state, started_at)
  VALUES (@id, @tenant, @caller, @caller_name, @caller_owner, @request, @action, @action_version, @effect, @credential, @version, @grant, @grantor, @params::jsonb, @digest, @state, `+started+`)
  ON CONFLICT (tenant, actor, request_id) DO NOTHING`, cask.Args{
		"id": out.id, "tenant": c.tenant, "caller": c.ID, "caller_name": c.Name, "caller_owner": c.Owner, "request": in.key, "action": in.action.Name(),
		"action_version": in.action.Version, "effect": string(in.action.Effect), "credential": p.Credential,
		"version": cred.Current, "grant": p.ID, "grantor": p.Grantor, "params": string(in.params.Canonical()), "digest": digest,
		"state": state,
	})
	if err != nil {
		return claimed{}, err
	}
	created, err := result.RowsAffected()
	if err != nil {
		return claimed{}, err
	}
	reason := "new"
	if created == 0 {
		old, err := db.Get[stored](ctx, `SELECT i.id::text, i.state, i.digest, COALESCE(i.grant_id::text, '') AS "grant", i.version,
  COALESCE(a.decided_by, '') AS approver, COALESCE(a.expires_at > clock_timestamp(), false) AS usable
  FROM invocations i LEFT JOIN approvals a ON a.invocation = i.id
  WHERE i.tenant = @tenant AND i.actor = @caller AND i.request_id = @request FOR UPDATE OF i`, cask.Args{
			"tenant": c.tenant, "caller": c.ID, "request": in.key,
		})
		if err != nil {
			return claimed{}, err
		}
		out.id = old.ID
		if old.Digest != digest {
			return claimed{}, refuse(coffersdk.ErrConflict, "this request ID was used for something else; use a new one")
		}
		if old.State != coffersdk.StateWaiting && old.State != coffersdk.StateApproved {
			return out, nil
		}
		same := old.Grant == p.ID && old.Version == cred.Current && old.Usable
		switch {
		case !p.Approval:
			// A grant without approval was made in the meantime.
			reason = "approval_not_needed"
		case old.State == coffersdk.StateApproved && same && old.Approver != "" && old.Approver == in.approver:
			reason = "approved"
		case old.State == coffersdk.StateWaiting && same:
			return out, nil
		default:
			// The approval, or the request for it, is void: it ran out,
			// or was for another grant or secret, or its approver may no
			// longer approve.
			reason = "asked_again"
			state = coffersdk.StateWaiting
		}
		if reason != "asked_again" {
			state = coffersdk.StatePending
		}
		if _, err := db.Exec(ctx, `UPDATE invocations SET state = @state, version = @version, grant_id = @grant, grantor = @grantor, actor_owner = @owner, params = @params::jsonb,
  started_at = CASE WHEN @state = 'pending' THEN clock_timestamp() END WHERE id = @id`, cask.Args{
			"id": out.id, "state": state, "version": cred.Current, "grant": p.ID, "grantor": p.Grantor, "owner": c.Owner,
			"params": string(in.params.Canonical()),
		}); err != nil {
			return claimed{}, err
		}
	}

	out.event = wake.Event{Stream: c.tenant, Actor: c.wakeActor().For(wake.UserActor(p.Grantor).Principal()),
		Resource: wake.Resource{Type: "invocation", ID: out.id}, RequestID: in.key, Attrs: map[string]any{
			"action": in.action.Name(), "action_version": in.action.Version, "credential_id": p.Credential, "version": cred.Current,
			"grant_id": p.ID, "scope": scopeOf(in.action, in.params), "digest": digest,
		}}
	if state == coffersdk.StateWaiting {
		if err := h.wait(ctx, in, out.id); err != nil {
			return claimed{}, err
		}
		out.raise(ctx, "invocation.request", wake.Pending, reason)
		return out, nil
	}
	if err := h.s.budget(p.Credential); err != nil {
		return claimed{}, err
	}
	if _, err := db.Exec(ctx, "UPDATE credentials SET last_used_at = clock_timestamp() WHERE id = @credential", cask.Args{
		"credential": p.Credential,
	}); err != nil {
		return claimed{}, err
	}
	out.secret, err = h.s.credentials.open(ctx, cred, cred.Current)
	if err != nil {
		return claimed{}, err
	}
	if reason == "approved" {
		out.event.Attrs["approver"] = in.approver
	}
	out.raise(ctx, "invocation.claim", wake.Pending, reason)
	return out, nil
}

// wait puts the invocation up for approval, anew if it was before.
func (h submit) wait(ctx context.Context, in submitInvocation, id string) error {
	n, err := h.s.db.Get[int](ctx, `SELECT count(*) FROM invocations i JOIN approvals a ON a.invocation = i.id
  WHERE i.tenant = @tenant AND i.actor = @by AND i.state IN ('waiting', 'approved') AND a.expires_at > clock_timestamp() AND i.id <> @id`, cask.Args{
		"tenant": in.caller.tenant, "by": in.caller.ID, "id": id,
	})
	if err != nil {
		return err
	}
	if n >= maxWaiting {
		return refuse(coffersdk.ErrLimited, "%d invocations are waiting for approval; wait for a decision", n)
	}
	_, err = h.s.db.Exec(ctx, `INSERT INTO approvals (invocation, requested_at, expires_at)
  VALUES (@id, clock_timestamp(), LEAST(clock_timestamp() + @seconds * interval '1 second', @expires::timestamptz))
  ON CONFLICT (invocation) DO UPDATE SET requested_at = excluded.requested_at, expires_at = excluded.expires_at,
  decision = NULL, decided_by = NULL, decided_at = NULL, lapsed_at = NULL`, cask.Args{
		"id": id, "seconds": int64(waitingTime / time.Second), "expires": in.permit.ExpiresAt,
	})
	if err != nil {
		return err
	}
	return h.s.tellApproval(ctx, event.ApprovalRequested, id)
}

func inForceOr(err error) error {
	if errors.Is(err, cask.ErrNotFound) || errors.Is(err, sql.ErrNoRows) {
		return errNotInForce
	}
	return err
}

// raise records a step of the invocation for the audit.
func (c claimed) raise(ctx context.Context, name string, outcome wake.Outcome, reason string) {
	e := c.event
	e.Action, e.Outcome, e.Reason = name, outcome, reason
	raise(ctx, e)
}

// perform sends the claimed request and records the answer. The claim is
// committed and never issued again, so neither depends on the caller any
// longer: one that disconnects now must not leave the outcome unknown. The
// engine's own timeout bounds the request.
func (s *Server) perform(ctx context.Context, c claimed, a *action.Action, params action.Params) error {
	ctx = context.WithoutCancel(ctx)
	outcome := s.engine.Do(ctx, a, params, c.secret)
	c.secret = ""
	if outcome.Wait > 0 {
		s.paused.Store(c.event.Attrs["credential_id"], time.Now().Add(outcome.Wait))
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := s.cmd.finish.Handle(ctx, finishInvocation{claim: c, outcome: outcome})
	return err
}

// finishInvocation records what became of a claimed invocation.
type finishInvocation struct {
	claim   claimed
	outcome action.Outcome
}

type finish struct{ s *Server }

func (h finish) Handle(ctx context.Context, in finishInvocation) (struct{}, error) {
	o := in.outcome
	// Nobody else may read the result of a caller whom ward deleted meanwhile.
	gone, err := h.s.deleted(ctx, appOf(in.claim.tenant), in.claim.event.Actor.ID)
	if err != nil {
		return struct{}{}, err
	}
	var result *string
	if o.State == action.Success && o.Result != nil && !gone {
		sealed := h.s.keys.SealStringStrict(string(o.Result), resultData(in.claim.tenant, in.claim.id))
		result = &sealed
	}
	// An answer that comes after the sweep gave up on it still counts.
	done, err := h.s.db.Exec(ctx, `UPDATE invocations SET state = @state, reason = @reason, status = NULLIF(@status, 0), upstream_id = @upstream_id,
  finished_at = clock_timestamp(), result = @result::text,
  result_expires_at = CASE WHEN @result::text IS NOT NULL THEN clock_timestamp() + @seconds * interval '1 second' END
  WHERE id = @id AND state IN ('pending', 'unknown')`, cask.Args{
		"id": in.claim.id, "state": string(o.State), "reason": o.Reason, "status": o.Status, "upstream_id": o.UpstreamID,
		"result": result, "seconds": int64(h.s.retention.Results / time.Second),
	})
	if err != nil {
		return struct{}{}, err
	}
	if n, err := done.RowsAffected(); err != nil || n != 1 {
		return struct{}{}, errors.Join(err, errors.New("the invocation is no longer pending"))
	}
	outcome := map[action.State]wake.Outcome{action.Success: wake.Success, action.Failed: wake.Failed, action.Unknown: wake.Pending}[o.State]
	in.claim.event.Attrs["status"] = o.Status
	in.claim.event.Attrs["upstream_id"] = o.UpstreamID
	in.claim.raise(ctx, "invocation.finish", outcome, cmp.Or(o.Reason, string(o.State)))
	return struct{}{}, nil
}

// recorded is an event whose audit record is complete.
type recorded struct {
	writ.EventMeta
	event wake.Event
}

// raise records e, in the transaction of the command that ctx belongs to.
func raise(ctx context.Context, e wake.Event) {
	writ.Raise(ctx, &recorded{Name: e.Action, Aggregate: e.Resource.ID, event: e})
}

// managerEvent returns the event of something a manager did.
func managerEvent(c caller, name, kind, id string, attrs map[string]any) wake.Event {
	return wake.Event{Stream: c.tenant, Actor: wake.UserActor(c.ID), Action: name, Resource: wake.Resource{Type: kind, ID: id}, Outcome: wake.Success, Attrs: attrs}
}

var _ Identity = (*authz.Client)(nil)
