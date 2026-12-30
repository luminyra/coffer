package application

import (
	"cmp"
	"context"
	"crypto/sha256"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/writ"
)

// Options holds the ports and configuration required to build a Service.
type Options struct {
	Store         Store
	Identity      Identity
	Readers       ReaderCache
	Sealer        Sealer
	DigestKey     []byte
	Actions       ActionRunner
	Auditor       Auditor
	PerCaller     RateLimiter
	PerCredential RateLimiter
	Retention     domain.Retention
	ConsoleURL    string
	Layers        []writ.Layer
	Commit        writ.Layer
}

// Service coordinates coffer's CQS commands, queries, and external workflows.
type Service struct {
	store         Store
	identity      Identity
	readers       ReaderCache
	sealer        Sealer
	digestKey     []byte
	actions       ActionRunner
	auditor       Auditor
	perCaller     RateLimiter
	perCredential RateLimiter
	paused        sync.Map // credential ID -> time.Time
	retention     domain.Retention
	consoleURL    string
	cmd           commands
	queries       Queries
}

// New constructs a Service from o.
func New(o Options) *Service {
	s := &Service{
		store:         o.Store,
		identity:      o.Identity,
		readers:       o.Readers,
		sealer:        o.Sealer,
		digestKey:     append([]byte(nil), o.DigestKey...),
		actions:       o.Actions,
		auditor:       o.Auditor,
		perCaller:     o.PerCaller,
		perCredential: o.PerCredential,
		retention: domain.Retention{
			Results: cmp.Or(o.Retention.Results, 7*24*time.Hour),
			Params:  cmp.Or(o.Retention.Params, 90*24*time.Hour),
		},
		consoleURL: strings.TrimSuffix(o.ConsoleURL, "/"),
	}
	s.queries = Queries{svc: s}
	s.buildCommands(o.Layers, o.Commit)
	return s
}

// Queries returns coffer's pure read interface.
func (s *Service) Queries() *Queries { return &s.queries }

// SetReaders attaches the reader cache after construction (useful when the
// cache wraps Service.Identify).
func (s *Service) SetReaders(r ReaderCache) { s.readers = r }

// Identify returns the caller that token belongs to. It fails for one who
// belongs to no tenant.
func (s *Service) Identify(ctx context.Context, token string) (domain.Caller, error) {
	known, err := s.identity.Principals(ctx, token)
	if err != nil {
		return domain.Caller{}, err
	}
	c := domain.Caller{
		Principal: known.Caller,
		Tenant:    domain.TenantOf(known.Caller),
		Token:     token,
	}
	if !c.Active || c.ID == "" || c.Tenant == "" {
		return domain.Caller{}, coffersdk.ErrDenied
	}
	return c, nil
}

// Authenticate identifies token (using the short-lived reader cache when
// recent is true) and enforces the per-caller rate limit for non-managers.
func (s *Service) Authenticate(ctx context.Context, token string, recent bool) (domain.Caller, error) {
	var (
		c   domain.Caller
		err error
	)
	if recent && s.readers != nil {
		c, err = s.readers.Get(ctx, token)
	} else {
		c, err = s.Identify(ctx, token)
	}
	if err != nil {
		return domain.Caller{}, err
	}
	if !domain.Manages(c.Principal) && s.perCaller != nil && !s.perCaller.Allow(c.Tenant+"\x00"+c.ID) {
		return domain.Caller{}, domain.Refuse(coffersdk.ErrLimited, "too many requests; try again in a minute")
	}
	return c, nil
}

// RecordDeniedManage audits a non-manager attempting a mutating management endpoint.
func (s *Service) RecordDeniedManage(ctx context.Context, c domain.Caller, path string) error {
	return s.auditor.Record(ctx, domain.AuditEntry{
		Stream:       c.Tenant,
		ActorKind:    domain.CallerActorKind(c),
		ActorID:      c.ID,
		Action:       "manage",
		ResourceType: "endpoint",
		ResourceID:   path,
		Outcome:      domain.OutcomeDenied,
		Reason:       "not_a_manager",
	})
}

// Vouch asks the identity service again about c and the owner of its machine,
// and about the grantors of permits and the approver.
func Vouch(ctx context.Context, id Identity, c domain.Caller, permits []domain.Permit, approver string) (kept []domain.Permit, approved bool, err error) {
	var ids []string
	if approver != "" {
		ids = append(ids, approver)
	}
	owned := c.Org != "" && c.Owner != ""
	if owned && c.Owner != approver {
		ids = append(ids, c.Owner)
	}
	for _, p := range permits {
		if !slices.Contains(ids, p.Grantor) && len(ids) < domain.MaxPrincipals {
			ids = append(ids, p.Grantor)
		}
	}
	now, err := id.Principals(ctx, c.Token, ids...)
	if err != nil {
		return nil, false, err
	}
	if now.Caller.ID != c.ID || now.Caller.Owner != c.Owner || domain.TenantOf(now.Caller) != c.Tenant || !domain.Invokes(now.Caller) {
		return nil, false, coffersdk.ErrDenied
	}
	member := func(uid string) (domain.Principal, bool) {
		p, ok := now.Principals[uid]
		return p, ok && p.ID == uid && p.Active && p.Kind == domain.KindUser && domain.TenantOf(p) == c.Tenant
	}
	if _, ok := member(c.Owner); owned && !ok {
		return nil, false, coffersdk.ErrDenied
	}
	vouches := func(uid string) bool {
		p, ok := member(uid)
		return ok && domain.Manages(p)
	}
	for _, p := range permits {
		if vouches(p.Grantor) {
			kept = append(kept, p)
		}
	}
	return kept, approver != "" && vouches(approver), nil
}

// Vouch calls the package-level Vouch using s.identity.
func (s *Service) Vouch(ctx context.Context, c domain.Caller, permits []domain.Permit, approver string) ([]domain.Permit, bool, error) {
	return Vouch(ctx, s.identity, c, permits, approver)
}

// budget reports whether the credential may be used for one more request.
func (s *Service) budget(credential string) error {
	if until, ok := s.paused.Load(credential); ok {
		if time.Now().Before(until.(time.Time)) {
			return domain.Refuse(coffersdk.ErrLimited, "the provider limits this credential; try again at %s", until.(time.Time).UTC().Format(time.RFC3339))
		}
		s.paused.Delete(credential)
	}
	if s.perCredential != nil && !s.perCredential.Allow(credential) {
		return domain.ErrCredentialBusy
	}
	return nil
}

// Register registers a new credential for the manager's tenant.
func (s *Service) Register(ctx context.Context, c domain.Caller, key string, in coffersdk.Registration) (coffersdk.Credential, error) {
	if _, ok := s.actions.Provider(in.Provider); !ok {
		return coffersdk.Credential{}, domain.Refuse(coffersdk.ErrInvalid, "provider: no such provider")
	}
	return s.cmd.register.Handle(ctx, RegisterCredential{Caller: c, Key: key, Registration: in})
}

// Rotate stages a new secret version for a credential.
func (s *Service) Rotate(ctx context.Context, c domain.Caller, id string, in coffersdk.Rotation) (coffersdk.Credential, error) {
	return s.cmd.rotate.Handle(ctx, RotateCredential{Caller: c, ID: id, Rotation: in})
}

// Activate makes a staged secret version active.
func (s *Service) Activate(ctx context.Context, c domain.Caller, id string, in coffersdk.Activation) (coffersdk.Credential, error) {
	return s.cmd.activate.Handle(ctx, ActivateCredential{Caller: c, ID: id, Activation: in})
}

// Disable stops every use of a credential.
func (s *Service) Disable(ctx context.Context, c domain.Caller, id string) (coffersdk.Credential, error) {
	return s.cmd.disable.Handle(ctx, DisableCredential{Caller: c, ID: id})
}

// Destroy removes the secret of a non-active version (or any version of a disabled credential).
func (s *Service) Destroy(ctx context.Context, c domain.Caller, id string, version int64) (coffersdk.Credential, error) {
	return s.cmd.destroy.Handle(ctx, DestroyVersion{Caller: c, ID: id, Version: version})
}

// TestCredential asks the provider whether it accepts a version of the secret.
func (s *Service) TestCredential(ctx context.Context, c domain.Caller, id string, in coffersdk.CredentialTest) (coffersdk.TestResult, error) {
	var none coffersdk.TestResult
	cred, err := s.store.FindCredential(ctx, id, c.Tenant)
	if err != nil {
		return none, err
	}
	if cred.Disabled {
		return none, domain.Refuse(coffersdk.ErrConflict, "the credential is disabled")
	}
	version := cmp.Or(in.Version, cred.Current)
	secret, err := s.openSecret(ctx, cred, version)
	if err != nil {
		return none, err
	}
	if err := s.budget(id); err != nil {
		return none, err
	}
	entry := domain.ManagerAuditEntry(c, "credential.test", "credential", id, map[string]any{"version": version})
	entry.Outcome = domain.OutcomePending
	if err := s.auditor.Record(ctx, entry); err != nil {
		return none, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	reason := s.actions.Check(ctx, cred.Provider, secret)
	entry.Outcome, entry.Reason = domain.OutcomeSuccess, reason
	if reason != "" {
		entry.Outcome = domain.OutcomeFailed
	}
	if err := s.auditor.Record(ctx, entry); err != nil {
		return none, err
	}
	return coffersdk.TestResult{OK: reason == "", Reason: reason}, nil
}

// Grant makes a grant of a manager.
func (s *Service) Grant(ctx context.Context, c domain.Caller, key string, in coffersdk.GrantRequest) (coffersdk.Grant, error) {
	var none coffersdk.Grant
	if !domain.ValidRequestKey(key) {
		return none, domain.ErrRequestKey
	}
	a := s.actions.Action(in.Action)
	if a == nil {
		return none, domain.Refuse(coffersdk.ErrInvalid, "action: no such action")
	}
	if left := time.Until(in.ExpiresAt); left <= 0 || left > domain.MaxGrantTime {
		return none, domain.Refuse(coffersdk.ErrInvalid, "expires_at: must be within 90 days from now")
	}
	if len(in.Subject) > 100 {
		return none, domain.ErrSubject
	}
	if id, err := uuid.Parse(in.Credential); err != nil || id.String() != in.Credential {
		return none, domain.Refuse(coffersdk.ErrInvalid, "credential_id: is not an ID")
	}
	digest, err := json.Marshal(in, json.Deterministic(true))
	if err != nil {
		return none, err
	}
	sum := sha256.Sum256(digest)
	if id, err := s.grantOf(ctx, c, key, sum[:]); id != "" || err != nil {
		if err != nil {
			return none, err
		}
		return s.queries.Grant(ctx, c, id)
	}

	known, err := s.identity.Principals(ctx, c.Token, in.Subject)
	if err != nil {
		return none, err
	}
	subject, ok := known.Principals[in.Subject]
	if !ok || subject.ID != in.Subject || !domain.Invokes(subject) || domain.TenantOf(subject) != c.Tenant {
		return none, domain.ErrSubject
	}
	if known.Caller.ID != c.ID || domain.TenantOf(known.Caller) != c.Tenant || !domain.Manages(known.Caller) {
		return none, coffersdk.ErrDenied
	}
	allowed, err := s.constrain(ctx, c, a, in)
	if err != nil {
		return none, err
	}
	approval := a.Effect() == domain.EffectWrite
	if in.Approval != nil {
		approval = *in.Approval
	}
	id, err := s.cmd.grant.Handle(ctx, MakeGrant{
		Caller:      c,
		Key:         key,
		Digest:      sum[:],
		Subject:     subject.ID,
		SubjectName: subject.Name,
		Credential:  in.Credential,
		Action:      a,
		Constraints: allowed,
		Approval:    approval,
		Expires:     in.ExpiresAt,
	})
	if err != nil {
		return none, err
	}
	return s.queries.Grant(ctx, c, id)
}

// RevokeGrant ends a grant and returns its updated view.
func (s *Service) RevokeGrant(ctx context.Context, c domain.Caller, id string) (coffersdk.Grant, error) {
	if _, err := s.cmd.revoke.Handle(ctx, RevokeGrant{Caller: c, ID: id}); err != nil {
		return coffersdk.Grant{}, err
	}
	return s.queries.Grant(ctx, c, id)
}

// Decide approves or denies a waiting invocation.
func (s *Service) Decide(ctx context.Context, in DecideInvocation) (coffersdk.Invocation, error) {
	return s.cmd.decide.Handle(ctx, in)
}

// Resolve records a manager's review of an unknown invocation.
func (s *Service) Resolve(ctx context.Context, c domain.Caller, id string, review coffersdk.Review) (coffersdk.Invocation, error) {
	return s.cmd.resolve.Handle(ctx, ResolveInvocation{Caller: c, ID: id, Review: review})
}

// Invoke performs a call of an agent, or puts it up for approval.
func (s *Service) Invoke(ctx context.Context, c domain.Caller, key string, in coffersdk.Call) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	if !domain.Invokes(c.Principal) {
		return none, s.RecordDeniedInvocation(ctx, c, key, in, "not_an_agent")
	}
	a := s.actions.Action(in.Action)
	if a == nil {
		return none, s.RecordDeniedInvocation(ctx, c, key, in, "no_grant")
	}
	permits, err := s.queries.Permits(ctx, c, a)
	if err != nil {
		return none, err
	}
	if len(permits) == 0 {
		return none, s.RecordDeniedInvocation(ctx, c, key, in, "no_grant")
	}
	if key == "" && a.Effect() == domain.EffectRead {
		key = uuid.NewV7().String()
	}
	if !domain.ValidRequestKey(key) {
		return none, domain.Refuse(coffersdk.ErrInvalid, "a write needs a request ID of 1 to 100 letters, digits, hyphens and underscores")
	}
	params, err := a.Bind(in.Params)
	if err != nil {
		return none, err
	}

	prior, _, err := s.store.FindPriorInvocation(ctx, c.Tenant, c.ID, key)
	if err != nil {
		return none, err
	}
	permits = slices.DeleteFunc(permits, func(p domain.Permit) bool {
		return in.Credential != "" && p.CredentialName != in.Credential || !p.Constraints.Allows(a.Scopes(), params)
	})
	if in.Credential == "" && slices.ContainsFunc(permits, func(p domain.Permit) bool { return p.Credential == prior.Credential }) {
		permits = slices.DeleteFunc(permits, func(p domain.Permit) bool { return p.Credential != prior.Credential })
	}
	if len(permits) == 0 {
		return none, s.RecordDeniedInvocation(ctx, c, key, in, "out_of_scope")
	}
	permits, approved, err := s.Vouch(ctx, c, permits, prior.Approver)
	if errors.Is(err, coffersdk.ErrDenied) || err == nil && len(permits) == 0 {
		return none, s.RecordDeniedInvocation(ctx, c, key, in, "no_longer_vouched_for")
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
		return none, domain.Refuse(coffersdk.ErrInvalid, "several credentials fit; name one of %s", strings.Join(names, ", "))
	}
	use := permits[0]
	if use.Approval {
		if i := slices.IndexFunc(permits, func(p domain.Permit) bool { return p.ID == prior.Grant }); i >= 0 {
			use = permits[i]
		}
	}
	approver := ""
	if approved {
		approver = prior.Approver
	}

	claim, err := s.cmd.submit.Handle(ctx, SubmitInvocation{
		Caller:   c,
		Key:      key,
		Action:   a,
		Params:   params,
		Permit:   use,
		Approver: approver,
	})
	if errors.Is(err, domain.ErrNotInForce) {
		return none, s.RecordDeniedInvocation(ctx, c, key, in, "no_longer_in_force")
	}
	if err != nil {
		return none, err
	}
	if claim.Secret != "" {
		if err := s.perform(ctx, claim, a, params); err != nil {
			return none, err
		}
	}
	return s.queries.Invocation(ctx, c, claim.ID)
}

// RecordDeniedInvocation audits a refused call to the caller's tenant and returns the refusal.
func (s *Service) RecordDeniedInvocation(ctx context.Context, c domain.Caller, key string, in coffersdk.Call, reason string) error {
	entry := domain.AuditEntry{
		Stream:       c.Tenant,
		ActorKind:    domain.CallerActorKind(c),
		ActorID:      c.ID,
		Action:       "invocation.submit",
		ResourceType: "action",
		ResourceID:   "invalid",
		Outcome:      domain.OutcomeDenied,
		Reason:       reason,
		Attrs:        map[string]any{},
	}
	if domain.ValidActionName(in.Action) {
		entry.ResourceID = in.Action
	}
	if domain.ValidRequestKey(key) {
		entry.RequestID = key
	}
	if domain.ValidCredentialName(in.Credential) {
		entry.Attrs["credential_name"] = in.Credential
	}
	if a := s.actions.Action(in.Action); a != nil {
		if params, err := a.Bind(in.Params); err == nil {
			entry.Attrs["scope"] = scopeOf(a, params)
		}
	}
	if err := s.auditor.Record(ctx, entry); err != nil {
		return err
	}
	return domain.Refuse(coffersdk.ErrDenied, "no such action, or no grant for it")
}

// Sweep settles invocations whose process ended before recording the answer.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	return s.cmd.sweep.Handle(ctx, SweepPending{})
}

// Clean removes results and parameters whose retention period has elapsed.
func (s *Service) Clean(ctx context.Context) (results, params int64, err error) {
	results, err = s.store.CleanExpiredResults(ctx)
	if err != nil {
		return results, 0, err
	}
	params, err = s.store.CleanExpiredParams(ctx, int64(s.retention.Params/time.Second))
	return results, params, err
}

// VerifyAudit checks the hash chain of every tenant's audit stream.
func (s *Service) VerifyAudit(ctx context.Context) (int64, error) {
	return s.auditor.VerifyAll(ctx)
}

// LapseApprovals tells others of the requests and approvals whose time ran out.
func (s *Service) LapseApprovals(ctx context.Context) (int, error) {
	var total int
	for {
		n, err := s.cmd.lapse.Handle(ctx, LapseApprovals{})
		total += n
		if err != nil || n < lapseBatch {
			return total, err
		}
	}
}

// Rekey authenticates every stored secret and result with the configured
// keyring and seals those under older keys again.
func (s *Service) Rekey(ctx context.Context) (int, error) {
	var changed int
	for _, kind := range []struct {
		list   func(ctx context.Context, afterID string, afterVersion int64) ([]RekeyItem, error)
		reseal func(r RekeyItem) (string, bool, error)
	}{
		{
			list: func(ctx context.Context, afterID string, afterVersion int64) ([]RekeyItem, error) {
				return s.store.ListSecretBatchForRekey(ctx, afterID, afterVersion, 100)
			},
			reseal: func(r RekeyItem) (string, bool, error) {
				return s.sealer.ResealSecret(r.Tenant, r.ID, r.Provider, r.Kind, r.Version, r.Ciphertext)
			},
		},
		{
			list: func(ctx context.Context, afterID string, _ int64) ([]RekeyItem, error) {
				return s.store.ListResultBatchForRekey(ctx, afterID, 100)
			},
			reseal: func(r RekeyItem) (string, bool, error) {
				return s.sealer.ResealResult(r.Tenant, r.ID, r.Ciphertext)
			},
		},
	} {
		last := RekeyItem{ID: domain.FirstID}
		for {
			batch, err := kind.list(ctx, last.ID, last.Version)
			if err != nil {
				return changed, err
			}
			if len(batch) == 0 {
				break
			}
			for _, r := range batch {
				last = r
				sealed, stale, err := kind.reseal(r)
				if err != nil {
					return changed, fmt.Errorf("%s version %d: %w", r.ID, r.Version, err)
				}
				if !stale {
					continue
				}
				updated, err := s.cmd.reseal.Handle(ctx, ResealValue{
					ID:      r.ID,
					Tenant:  r.Tenant,
					Version: r.Version,
					Stored:  r.Ciphertext,
					Sealed:  sealed,
				})
				if err != nil {
					return changed, err
				}
				if updated {
					changed++
				}
			}
		}
	}
	return changed, nil
}

// PrincipalDeleted removes what coffer keeps for a user or machine deleted by Ward.
func (s *Service) PrincipalDeleted(ctx context.Context, app, id string, at time.Time) error {
	_, err := s.cmd.forget.Handle(ctx, DeletePrincipal{App: app, ID: id, At: at})
	return err
}

// DeletePrincipal removes what coffer keeps for a known principal and returns the audit entry count.
func (s *Service) DeletePrincipal(ctx context.Context, app, id string, at time.Time) (int, error) {
	if strings.Contains(app, "/") {
		return 0, domain.Refuse(coffersdk.ErrInvalid, "the app has no slash")
	}
	known, err := s.store.IsPrincipalKnown(ctx, app, id)
	if err != nil {
		return 0, err
	}
	if !known {
		return 0, domain.Refuse(coffersdk.ErrInvalid, "Coffer keeps nothing of this ID in this app")
	}
	return s.cmd.forget.Handle(ctx, DeletePrincipal{App: app, ID: id, At: at})
}

// AppDeleted removes what coffer keeps for an app deleted by Ward.
func (s *Service) AppDeleted(ctx context.Context, app string, at time.Time) error {
	if strings.Contains(app, "/") {
		return domain.Refuse(coffersdk.ErrInvalid, "the app has no slash")
	}
	_, err := s.cmd.forgetApp.Handle(ctx, DeleteApp{App: app, At: at})
	return err
}

// Internal helpers shared by commands and service methods.

func (s *Service) sealSecret(ctx context.Context, c *domain.Credential, version int64, secret string, expires time.Time) error {
	ciphertext := s.sealer.SealSecret(c.Tenant, c.ID(), c.Provider, c.Kind, version, secret)
	return s.store.InsertCredentialVersion(ctx, c.ID(), version, ciphertext, expires)
}

func (s *Service) openSecret(ctx context.Context, c *domain.Credential, version int64) (string, error) {
	ciphertext, err := s.store.GetCredentialCiphertext(ctx, c.ID(), version)
	if err != nil {
		return "", err
	}
	return s.sealer.OpenSecret(c.Tenant, c.ID(), c.Provider, c.Kind, version, ciphertext)
}

func (s *Service) notDeleted(ctx context.Context, tenant string, ids ...string) error {
	slices.Sort(ids)
	for _, id := range ids {
		gone, err := s.store.IsDeletedPrincipal(ctx, domain.AppOf(tenant), id)
		if err != nil {
			return err
		}
		if gone {
			return coffersdk.ErrDenied
		}
	}
	return nil
}

func (s *Service) constrain(ctx context.Context, c domain.Caller, a Action, in coffersdk.GrantRequest) (domain.Constraints, error) {
	scopes := a.Scopes()
	for _, name := range slices.Sorted(maps.Keys(in.Constraints)) {
		if !slices.Contains(scopes, name) {
			return nil, domain.Refuse(coffersdk.ErrInvalid, "constraints: %q is not a scope parameter of the action", clip(name))
		}
	}
	cred, err := s.store.FindCredential(ctx, in.Credential, c.Tenant)
	if err != nil {
		return nil, err
	}
	if cred.Disabled {
		return nil, domain.Refuse(coffersdk.ErrConflict, "the credential is disabled")
	}
	if cred.Provider != a.Provider() {
		return nil, domain.Refuse(coffersdk.ErrInvalid, "credential_id: is for another provider than the action")
	}
	var secret string
	out := domain.Constraints{}
	for _, name := range scopes {
		values := in.Constraints[name]
		if len(values) == 0 || len(values) > domain.MaxScopeValues {
			return nil, domain.Refuse(coffersdk.ErrInvalid, "constraints: %s needs 1 to %d values", name, domain.MaxScopeValues)
		}
		for _, value := range values {
			v := coffersdk.ScopeValue{Value: value}
			switch {
			case domain.ValidID(value):
			case a.Resolvable(name, value):
				if secret == "" {
					if secret, err = s.openSecret(ctx, cred, cred.Current); err != nil {
						return nil, err
					}
					entry := domain.ManagerAuditEntry(c, "credential.resolve", "credential", in.Credential, map[string]any{"version": cred.Current, "action": a.Name()})
					if err := s.auditor.Record(ctx, entry); err != nil {
						return nil, err
					}
				}
				if err := s.budget(in.Credential); err != nil {
					return nil, err
				}
				var reason string
				if v.Value, v.Label, reason = s.actions.Resolve(ctx, a, name, value, secret); reason != "" {
					return nil, domain.Refuse(coffersdk.ErrInvalid, "constraints: %s %q was not found with this credential: %s", name, value, reason)
				}
			default:
				return nil, domain.Refuse(coffersdk.ErrInvalid, "constraints: %s %q is neither an ID nor a name", name, clip(value))
			}
			if !slices.ContainsFunc(out[name], func(w coffersdk.ScopeValue) bool { return w.Value == v.Value }) {
				out[name] = append(out[name], v)
			}
		}
	}
	return out, nil
}

func clip(s string) string {
	if len(s) > 100 {
		return s[:100]
	}
	return s
}

func scopeOf(a Action, params ActionParams) map[string]any {
	out := map[string]any{}
	for _, name := range a.Scopes() {
		out[name] = params[name]
	}
	return out
}
