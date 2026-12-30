package application

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"slices"
	"strings"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/wake"
)

// Queries serves coffer's pure read paths (CQS read side). None of these
// methods wrap themselves in writ.Query or mutate state.
type Queries struct {
	svc *Service
}

// WhoAmI returns the console identity summary for c.
func (q *Queries) WhoAmI(c domain.Caller) domain.WhoAmI {
	return domain.NewWhoAmI(c)
}

// Providers returns every configured provider and its compiled actions.
func (q *Queries) Providers() []coffersdk.Provider {
	var out []coffersdk.Provider
	for _, name := range q.svc.actions.ProviderNames() {
		p, ok := q.svc.actions.Provider(name)
		if !ok {
			continue
		}
		v := coffersdk.Provider{Name: name, Title: p.Title, Origin: p.Origin, Kinds: []string{coffersdk.KindToken}}
		for _, n := range q.svc.actions.ActionNames() {
			if a := q.svc.actions.Action(n); a != nil && a.Provider() == name {
				v.Actions = append(v.Actions, describeAction(a))
			}
		}
		out = append(out, v)
	}
	return out
}

// Actions returns the actions that grants let the caller perform, with what
// they allow. Others are not mentioned.
func (q *Queries) Actions(ctx context.Context, c domain.Caller) ([]coffersdk.Action, error) {
	if !domain.Invokes(c.Principal) {
		return nil, coffersdk.ErrDenied
	}
	permits, err := q.Permits(ctx, c, nil)
	if err != nil {
		return nil, err
	}
	out := []coffersdk.Action{}
	for _, p := range permits {
		i := slices.IndexFunc(out, func(a coffersdk.Action) bool { return a.Name == p.Action })
		if i < 0 {
			i = len(out)
			out = append(out, describeAction(q.svc.actions.Action(p.Action)))
		}
		out[i].Grants = append(out[i].Grants, coffersdk.ActionGrant{
			Credential:  p.CredentialName,
			Constraints: p.Constraints,
			Approval:    p.Approval,
			ExpiresAt:   p.ExpiresAt,
		})
	}
	slices.SortFunc(out, func(a, b coffersdk.Action) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

// Permits returns the grants in force that let c perform a, or any action
// when a is nil: those for the action's present version, the ones without
// approval first, then the ones that last longest.
func (q *Queries) Permits(ctx context.Context, c domain.Caller, a Action) ([]domain.Permit, error) {
	name := ""
	if a != nil {
		name = a.Name()
	}
	rows, err := q.svc.store.ListActivePermits(ctx, c.Tenant, c.ID, name)
	if err != nil {
		return nil, err
	}
	var out []domain.Permit
	for _, r := range rows {
		if known := q.svc.actions.Action(r.Action); known != nil && known.Version() == r.ActionVersion {
			out = append(out, r.Permit)
		}
	}
	return out, nil
}

// ListCredentials returns a page of the caller's tenant's credentials.
func (q *Queries) ListCredentials(ctx context.Context, c domain.Caller, p domain.Paging) (coffersdk.Page[coffersdk.Credential], error) {
	rows, err := q.svc.store.ListCredentials(ctx, c.Tenant, p)
	return pageOf(rows, err, p, viewCredential, func(r CredentialRecord) string { return r.ID })
}

// Credential returns a credential of the caller's tenant with its versions.
func (q *Queries) Credential(ctx context.Context, c domain.Caller, id string) (coffersdk.Credential, error) {
	row, versions, err := q.svc.store.GetCredentialView(ctx, c.Tenant, id)
	if err != nil {
		return coffersdk.Credential{}, err
	}
	out := viewCredential(row)
	out.Versions = versions
	return out, nil
}

// ListGrants returns a page of grants matching f.
func (q *Queries) ListGrants(ctx context.Context, c domain.Caller, f domain.GrantFilter, p domain.Paging) (coffersdk.Page[coffersdk.Grant], error) {
	rows, err := q.svc.store.ListGrants(ctx, c.Tenant, f, p)
	return pageOf(rows, err, p, q.viewGrant, func(r GrantRecord) string { return r.ID })
}

// Grant returns a single grant of the caller's tenant.
func (q *Queries) Grant(ctx context.Context, c domain.Caller, id string) (coffersdk.Grant, error) {
	row, err := q.svc.store.GetGrantView(ctx, c.Tenant, id)
	if err != nil {
		return coffersdk.Grant{}, err
	}
	return q.viewGrant(row), nil
}

// ListInvocations returns a page of invocations matching f for a manager.
func (q *Queries) ListInvocations(ctx context.Context, c domain.Caller, f domain.InvocationFilter, p domain.Paging) (coffersdk.Page[coffersdk.Invocation], error) {
	rows, err := q.svc.store.ListInvocations(ctx, c.Tenant, f, p)
	return pageOf(rows, err, p, func(r InvocationRecord) coffersdk.Invocation { return q.viewInvocation(r, true) }, func(r InvocationRecord) string { return r.ID })
}

// ListApprovals returns the invocations that a manager can decide about.
func (q *Queries) ListApprovals(ctx context.Context, c domain.Caller, p domain.Paging) (coffersdk.Page[coffersdk.Invocation], error) {
	rows, err := q.svc.store.ListApprovals(ctx, c.Tenant, p)
	return pageOf(rows, err, p, func(r InvocationRecord) coffersdk.Invocation { return q.viewInvocation(r, true) }, func(r InvocationRecord) string { return r.ID })
}

// Invocation returns an invocation of c with its unsealed result.
func (q *Queries) Invocation(ctx context.Context, c domain.Caller, id string) (coffersdk.Invocation, error) {
	r, err := q.svc.store.GetInvocationView(ctx, c.Tenant, id, c.ID)
	if err != nil {
		return coffersdk.Invocation{}, err
	}
	out := q.viewInvocation(r, false)
	if r.Result != "" {
		result, err := q.svc.sealer.OpenResult(c.Tenant, id, r.Result)
		if err != nil {
			return coffersdk.Invocation{}, err
		}
		out.Result = jsontext.Value(result)
	}
	return out, nil
}

// LookInvocation returns an invocation to its caller, who must still hold a
// grant that covers it, or to a manager. To anyone else it does not exist.
func (q *Queries) LookInvocation(ctx context.Context, c domain.Caller, id string) (coffersdk.Invocation, error) {
	var none coffersdk.Invocation
	if domain.Manages(c.Principal) {
		r, err := q.svc.store.GetInvocationView(ctx, c.Tenant, id, "")
		if err != nil {
			return none, err
		}
		return q.viewInvocation(r, true), nil
	}
	if !domain.Invokes(c.Principal) {
		return none, coffersdk.ErrDenied
	}
	out, err := q.Invocation(ctx, c, id)
	if err != nil {
		return none, err
	}
	a := q.svc.actions.Action(out.Action)
	if a == nil {
		return none, coffersdk.ErrDenied
	}
	permits, err := q.Permits(ctx, c, a)
	if err != nil {
		return none, err
	}
	var params ActionParams
	raw, err := q.svc.store.GetInvocationParamsRaw(ctx, c.Tenant, id)
	if err != nil {
		return none, err
	}
	if raw != "" {
		if params, err = a.Bind([]byte(raw)); err != nil {
			return none, err
		}
	}
	var covering []domain.Permit
	for _, p := range permits {
		if p.CredentialName == out.Credential && p.Constraints.Allows(a.Scopes(), params) {
			covering = append(covering, p)
		}
	}
	covering, _, err = q.svc.Vouch(ctx, c, covering, "")
	if err != nil {
		return none, err
	}
	if len(covering) == 0 {
		return none, coffersdk.ErrDenied
	}
	return out, nil
}

// Audit queries the tenant's audit stream.
func (q *Queries) Audit(ctx context.Context, c domain.Caller, query wake.Query) (wake.Page, error) {
	query.Stream = c.Tenant
	return q.svc.auditor.Query(ctx, query)
}

// Apps returns the apps of which coffer keeps something and never heard that they
// were deleted, by ID.
func (q *Queries) Apps(ctx context.Context) ([]string, error) { return q.svc.store.ListActiveApps(ctx) }

// Principals returns the users and machines of an app of whom coffer keeps
// something and never heard that they were deleted, by ID.
func (q *Queries) Principals(ctx context.Context, app string) ([]string, error) {
	seen, err := q.svc.store.HasSeenApp(ctx, app)
	if err != nil {
		return nil, err
	}
	if app == "" || strings.Contains(app, "/") || !seen {
		return nil, domain.Refuse(coffersdk.ErrInvalid, "Coffer has never seen this app")
	}
	return q.svc.store.ListActivePrincipals(ctx, app)
}

// Holdings returns what DeletePrincipal would take from a principal.
func (q *Queries) Holdings(ctx context.Context, app, id string) (domain.Holdings, error) {
	return q.svc.store.GetPrincipalHoldings(ctx, app, id)
}

// ActionNames returns the sorted names of all actions in the catalog.
func (q *Queries) ActionNames() []string { return q.svc.actions.ActionNames() }

// Action returns the catalog action with name, or nil.
func (q *Queries) Action(name string) Action { return q.svc.actions.Action(name) }

func viewCredential(r CredentialRecord) coffersdk.Credential {
	return coffersdk.Credential{
		ID:         r.ID,
		Name:       r.Name,
		Provider:   r.Provider,
		Kind:       r.Kind,
		Active:     r.Active,
		Version:    r.Version,
		ExpiresAt:  r.ExpiresAt,
		CreatedBy:  r.CreatedBy,
		CreatedAt:  r.CreatedAt,
		LastUsedAt: r.LastUsedAt,
	}
}

func (q *Queries) viewGrant(r GrantRecord) coffersdk.Grant {
	a := q.svc.actions.Action(r.Action)
	name, warning := domain.Legible(r.SubjectName), ""
	if a != nil && a.Effect() == domain.EffectWrite && !r.Approval {
		warning = domain.UnattendedWarning
	}
	return coffersdk.Grant{
		ID:             r.ID,
		Subject:        r.Subject,
		SubjectName:    name,
		Hidden:         domain.HiddenMarks(map[string]string{"subject_name": name}),
		Warning:        warning,
		Grantor:        r.Grantor,
		Credential:     r.Credential,
		CredentialName: r.CredentialName,
		Action:         r.Action,
		ActionVersion:  r.ActionVersion,
		Constraints:    r.Constraints,
		Approval:       r.Approval,
		CreatedAt:      r.CreatedAt,
		ExpiresAt:      r.ExpiresAt,
		RevokedAt:      r.RevokedAt,
		RevokedBy:      r.RevokedBy,
		Live:           r.Live && a != nil && a.Version() == r.ActionVersion,
	}
}

func (q *Queries) viewInvocation(r InvocationRecord, manager bool) coffersdk.Invocation {
	out := coffersdk.Invocation{
		ID:            r.ID,
		Request:       r.Request,
		Action:        r.Action,
		ActionVersion: r.ActionVersion,
		Effect:        r.Effect,
		Credential:    r.Credential,
		State:         r.State,
		Reason:        r.Reason,
		ResultExpired: r.ResultExpired,
		CreatedAt:     r.CreatedAt,
		StartedAt:     r.StartedAt,
		FinishedAt:    r.FinishedAt,
	}
	if r.State == coffersdk.StateWaiting || r.State == coffersdk.StateApproved {
		out.Approval = &coffersdk.Approval{Digest: r.Digest, ExpiresAt: r.ApprovalExpiresAt, URL: q.svc.approvalURL(r.ID)}
	}
	if !manager {
		return out
	}
	out.Actor, out.ActorName, out.Grantor, out.Grant = r.Actor, domain.Legible(r.ActorName), r.Grantor, r.Grant
	texts := map[string]string{"actor_name": out.ActorName}
	out.Status, out.UpstreamID = r.Status, r.UpstreamID
	if r.Params != "" {
		out.Params = jsontext.Value(r.Params)
		var params map[string]any
		if json.Unmarshal(out.Params, &params) == nil {
			for name, value := range params {
				if text, ok := value.(string); ok {
					texts["params."+name] = text
				}
			}
		}
	}
	out.Hidden = domain.HiddenMarks(texts)
	if out.Approval != nil {
		out.Approval.DecidedBy, out.Approval.DecidedAt = r.DecidedBy, r.DecidedAt
		out.Approval.Scope = map[string]coffersdk.ScopeValue{}
		if a := q.svc.actions.Action(r.Action); a != nil {
			if params, err := a.Bind([]byte(r.Params)); err == nil {
				for name, value := range scopeOf(a, params) {
					for _, v := range r.Constraints[name] {
						if v.Value == value {
							out.Approval.Scope[name] = v
						}
					}
				}
			}
		}
	}
	if r.Finding != "" {
		out.Review = &coffersdk.Review{Finding: r.Finding, Evidence: r.Evidence, Reviewer: r.Reviewer, ReviewedAt: r.ReviewedAt}
	}
	return out
}

func describeAction(a Action) coffersdk.Action {
	schema, _ := json.Marshal(a.Schema(), json.Deterministic(true))
	return coffersdk.Action{
		Name:        a.Name(),
		Title:       a.Title(),
		Description: a.Description(),
		Provider:    a.Provider(),
		Version:     a.Version(),
		Effect:      string(a.Effect()),
		Params:      schema,
		Scope:       a.Scopes(),
	}
}

// pageOf slices rows, of which limit+1 were requested, into a coffersdk.Page.
func pageOf[R, V any](rows []R, err error, p domain.Paging, view func(R) V, id func(R) string) (coffersdk.Page[V], error) {
	out := coffersdk.Page[V]{Items: []V{}}
	if err != nil {
		return out, err
	}
	if len(rows) > p.Limit {
		rows = rows[:p.Limit]
		out.Next = id(rows[p.Limit-1])
	}
	for _, r := range rows {
		out.Items = append(out.Items, view(r))
	}
	return out, nil
}
