package coffer

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	json "encoding/json/v2"
	"maps"
	"slices"
	"time"
	"uuid"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/action"
	coffersdk "github.com/luminyra/coffer/sdk"
)

const (
	maxGrantTime   = 90 * 24 * time.Hour
	maxScopeValues = 20
)

// grant makes a grant of a manager. It asks ward about the subject and the
// provider about the names of repositories before it runs the command.
func (s *Server) grant(ctx context.Context, c caller, key string, in coffersdk.GrantRequest) (coffersdk.Grant, error) {
	var none coffersdk.Grant
	if !requestKey.MatchString(key) {
		return none, errRequestKey
	}
	a := s.engine.Action(in.Action)
	if a == nil {
		return none, refuse(coffersdk.ErrInvalid, "action: no such action")
	}
	if left := time.Until(in.ExpiresAt); left <= 0 || left > maxGrantTime {
		return none, refuse(coffersdk.ErrInvalid, "expires_at: must be within 90 days from now")
	}
	if len(in.Subject) > 100 {
		return none, errSubject
	}
	if id, err := uuid.Parse(in.Credential); err != nil || id.String() != in.Credential {
		return none, refuse(coffersdk.ErrInvalid, "credential_id: is not an ID")
	}
	digest, err := json.Marshal(in, json.Deterministic(true))
	if err != nil {
		return none, err
	}
	sum := sha256.Sum256(digest)
	// A repeated request returns its grant without asking anyone again.
	if id, err := s.grantOf(ctx, c, key, sum[:]); id != "" || err != nil {
		if err != nil {
			return none, err
		}
		return s.oneGrant(ctx, c, id)
	}

	known, err := s.identity.Principals(ctx, c.token, in.Subject)
	if err != nil {
		return none, err
	}
	subject, ok := known.Principals[in.Subject]
	if !ok || subject.ID != in.Subject || !invokes(subject) || tenantOf(subject) != c.tenant {
		return none, errSubject
	}
	if known.Caller.ID != c.ID || tenantOf(known.Caller) != c.tenant || !manages(known.Caller) {
		return none, coffersdk.ErrDenied
	}
	allowed, err := s.constrain(ctx, c, a, in)
	if err != nil {
		return none, err
	}
	approval := a.Effect == action.Write
	if in.Approval != nil {
		approval = *in.Approval
	}
	id, err := s.cmd.grant.Handle(ctx, makeGrant{caller: c, key: key, digest: sum[:], subject: subject.ID, subjectName: subject.Name,
		credential: in.Credential, action: a, constraints: allowed, approval: approval, expires: in.ExpiresAt})
	if err != nil {
		return none, err
	}
	return s.oneGrant(ctx, c, id)
}

// grantOf returns the ID of the grant that the caller made with key, empty
// without one.
func (s *Server) grantOf(ctx context.Context, c caller, key string, digest []byte) (string, error) {
	rows, err := s.db.List[struct {
		ID            string
		RequestDigest []byte
	}](ctx, "SELECT id::text, request_digest FROM grants WHERE tenant = @tenant AND grantor = @caller AND request_id = @request", cask.Args{
		"tenant": c.tenant, "caller": c.ID, "request": key,
	})
	if err != nil || len(rows) == 0 {
		return "", err
	}
	if !bytes.Equal(rows[0].RequestDigest, digest) {
		return "", errKeyReused
	}
	return rows[0].ID, nil
}

// constrain checks the requested constraints: every scope parameter of a
// has values, nothing else does, and there is no way to allow all. It looks
// up the values that are names with the credential itself.
func (s *Server) constrain(ctx context.Context, c caller, a *action.Action, in coffersdk.GrantRequest) (constraints, error) {
	scopes := a.Scopes()
	for _, name := range slices.Sorted(maps.Keys(in.Constraints)) {
		if !slices.Contains(scopes, name) {
			return nil, refuse(coffersdk.ErrInvalid, "constraints: %q is not a scope parameter of the action", clip(name))
		}
	}
	cred, err := s.credentials.find(ctx, in.Credential, c.tenant)
	if err != nil {
		return nil, err
	}
	if cred.Disabled {
		return nil, refuse(coffersdk.ErrConflict, "the credential is disabled")
	}
	if cred.Provider != a.Provider {
		return nil, refuse(coffersdk.ErrInvalid, "credential_id: is for another provider than the action")
	}
	var secret string
	out := constraints{}
	for _, name := range scopes {
		values := in.Constraints[name]
		if len(values) == 0 || len(values) > maxScopeValues {
			return nil, refuse(coffersdk.ErrInvalid, "constraints: %s needs 1 to %d values", name, maxScopeValues)
		}
		for _, value := range values {
			v := coffersdk.ScopeValue{Value: value}
			switch {
			case action.ValidID(value):
			case a.Resolvable(name, value):
				if secret == "" {
					if secret, err = s.credentials.open(ctx, cred, cred.Current); err != nil {
						return nil, err
					}
					event := managerEvent(c, "credential.resolve", "credential", in.Credential, map[string]any{"version": cred.Current, "action": a.Name()})
					if _, err := s.audit.Record(ctx, event); err != nil {
						return nil, err
					}
				}
				if err := s.budget(in.Credential); err != nil {
					return nil, err
				}
				var reason string
				if v.Value, v.Label, reason = s.engine.Resolve(ctx, a, name, value, secret); reason != "" {
					return nil, refuse(coffersdk.ErrInvalid, "constraints: %s %q was not found with this credential: %s", name, value, reason)
				}
			default:
				return nil, refuse(coffersdk.ErrInvalid, "constraints: %s %q is neither an ID nor a name", name, clip(value))
			}
			if !slices.ContainsFunc(out[name], func(w coffersdk.ScopeValue) bool { return w.Value == v.Value }) {
				out[name] = append(out[name], v)
			}
		}
	}
	return out, nil
}

// clip shortens a value that an error quotes.
func clip(s string) string {
	if len(s) > 100 {
		return s[:100]
	}
	return s
}

// makeGrant stores a grant whose parts were checked. Repeating it with the
// same key returns the ID of the first.
type makeGrant struct {
	caller                           caller
	key                              string
	digest                           []byte
	subject, subjectName, credential string
	action                           *action.Action
	constraints                      constraints
	approval                         bool
	expires                          time.Time
}

type grant struct{ s *Server }

func (h grant) Handle(ctx context.Context, in makeGrant) (string, error) {
	if err := h.s.notDeleted(ctx, in.caller.tenant, in.subject, in.caller.ID); err != nil {
		return "", err
	}
	c, err := h.s.credentials.load(ctx, in.credential, in.caller.tenant)
	if err != nil {
		return "", err
	}
	if c.Disabled {
		return "", refuse(coffersdk.ErrConflict, "the credential is disabled")
	}
	id := uuid.NewV7().String()
	result, err := h.s.db.Exec(ctx, `INSERT INTO grants (id, tenant, subject, subject_name, grantor, request_id, request_digest, credential,
  action, action_version, constraints, approval, expires_at)
  VALUES (@id, @tenant, @subject, @subject_name, @by, @request, @digest, @credential, @action, @action_version, @constraints, @approval, @expires) ON CONFLICT (tenant, grantor, request_id) DO NOTHING`, cask.Args{
		"id": id, "tenant": in.caller.tenant, "subject": in.subject, "subject_name": in.subjectName, "by": in.caller.ID,
		"request": in.key, "digest": in.digest, "credential": in.credential, "action": in.action.Name(),
		"action_version": in.action.Version, "constraints": cask.JSON[constraints]{V: in.constraints}, "approval": in.approval,
		"expires": in.expires,
	})
	if err != nil {
		return "", err
	}
	if n, err := result.RowsAffected(); err != nil {
		return "", err
	} else if n == 0 {
		return h.s.grantOf(ctx, in.caller, in.key, in.digest)
	}
	event := managerEvent(in.caller, "grant.create", "grant", id, map[string]any{
		"subject": in.subject, "credential_id": in.credential, "action": in.action.Name(), "action_version": in.action.Version,
		"constraints": in.constraints, "approval": in.approval, "expires_at": in.expires.UTC(),
	})
	event.RequestID = in.key
	raise(ctx, event)
	return id, nil
}

// revokeGrant ends a grant at once: what waits for approval under it can no
// longer run. Revoking a revoked grant changes and audits nothing.
type revokeGrant struct {
	caller caller
	id     string
}

type revoke struct{ s *Server }

func (h revoke) Handle(ctx context.Context, in revokeGrant) (struct{}, error) {
	revoked, err := h.s.db.Get[bool](ctx, "SELECT revoked_at IS NOT NULL FROM grants WHERE id = @id AND tenant = @tenant FOR UPDATE", cask.Args{
		"id": in.id, "tenant": in.caller.tenant,
	})
	if err != nil || revoked {
		return struct{}{}, err
	}
	if _, err := h.s.db.Exec(ctx, "UPDATE grants SET revoked_at = clock_timestamp(), revoked_by = @by WHERE id = @id", cask.Args{
		"id": in.id, "by": in.caller.ID,
	}); err != nil {
		return struct{}{}, err
	}
	raise(ctx, managerEvent(in.caller, "grant.revoke", "grant", in.id, nil))
	return struct{}{}, nil
}

// unattended is the warning on a grant to write without approval.
const unattended = "Nobody sees what the subject writes with this grant before it is sent. It is published as the owner of the credential, and what a bot or a workflow of the repository does on a comment or an issue, such as deploying or merging, happens too."

type grantRow struct {
	ID, Subject, SubjectName, Grantor string
	Credential, CredentialName        string
	Action                            string
	ActionVersion                     int64
	Constraints                       cask.JSON[constraints]
	Approval                          bool
	CreatedAt, ExpiresAt              time.Time
	RevokedAt                         cask.Time
	RevokedBy                         string
	Live                              bool
}

const grantRows = `SELECT g.id::text, g.subject, g.subject_name, g.grantor, c.id::text AS credential, c.name AS credential_name,
  g.action, g.action_version, g.constraints, g.approval, g.created_at, g.expires_at, g.revoked_at, COALESCE(g.revoked_by, '') AS revoked_by,
  (` + inForce + `) AS live
  FROM grants g JOIN credentials c ON c.id = g.credential
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version WHERE g.tenant = @tenant`

func (s *Server) viewGrant(r grantRow) coffersdk.Grant {
	a := s.engine.Action(r.Action)
	name, warning := action.Legible(r.SubjectName), ""
	if a != nil && a.Effect == action.Write && !r.Approval {
		warning = unattended
	}
	return coffersdk.Grant{ID: r.ID, Subject: r.Subject, SubjectName: name, Hidden: hidden(map[string]string{"subject_name": name}), Warning: warning, Grantor: r.Grantor, Credential: r.Credential,
		CredentialName: r.CredentialName, Action: r.Action, ActionVersion: r.ActionVersion, Constraints: r.Constraints.V, Approval: r.Approval,
		CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, RevokedAt: r.RevokedAt.Time, RevokedBy: r.RevokedBy,
		Live: r.Live && a != nil && a.Version == r.ActionVersion}
}

func (s *Server) oneGrant(ctx context.Context, c caller, id string) (coffersdk.Grant, error) {
	row, err := s.db.Get[grantRow](ctx, grantRows+" AND g.id = @id", cask.Args{"tenant": c.tenant, "id": id})
	if err != nil {
		return coffersdk.Grant{}, err
	}
	return s.viewGrant(row), nil
}

// grantFilter narrows the list of grants. Empty fields do not.
type grantFilter struct{ subject, credential string }

func (s *Server) listGrants(ctx context.Context, c caller, f grantFilter, p paging) (coffersdk.Page[coffersdk.Grant], error) {
	rows, err := s.db.List[grantRow](ctx, grantRows+` AND g.id < @before::uuid AND (@subject = '' OR g.subject = @subject) AND (@credential = '' OR g.credential::text = @credential)
  ORDER BY g.id DESC LIMIT @limit`, cask.Args{
		"tenant": c.tenant, "before": p.before, "subject": f.subject, "credential": f.credential, "limit": p.limit + 1,
	})
	return page(rows, err, p, s.viewGrant, func(r grantRow) string { return r.ID })
}

// actions returns the actions that grants let the caller perform, with what
// they allow. Others are not mentioned.
func (s *Server) actions(ctx context.Context, c caller) ([]coffersdk.Action, error) {
	permits, err := s.permits(ctx, c, nil)
	if err != nil {
		return nil, err
	}
	out := []coffersdk.Action{}
	for _, p := range permits {
		i := slices.IndexFunc(out, func(a coffersdk.Action) bool { return a.Name == p.Action })
		if i < 0 {
			i = len(out)
			out = append(out, describe(s.engine.Action(p.Action)))
		}
		out[i].Grants = append(out[i].Grants, coffersdk.ActionGrant{Credential: p.CredentialName, Constraints: p.Constraints.V, Approval: p.Approval, ExpiresAt: p.ExpiresAt})
	}
	slices.SortFunc(out, func(a, b coffersdk.Action) int { return cmp.Compare(a.Name, b.Name) })
	return out, nil
}

func describe(a *action.Action) coffersdk.Action {
	schema, _ := json.Marshal(a.Schema(), json.Deterministic(true))
	return coffersdk.Action{Name: a.Name(), Title: a.Title, Description: a.Description, Provider: a.Provider, Version: a.Version,
		Effect: string(a.Effect), Params: schema, Scope: a.Scopes()}
}

// providers returns everything that coffer can do.
func (s *Server) providers() []coffersdk.Provider {
	var out []coffersdk.Provider
	for _, name := range slices.Sorted(maps.Keys(s.engine.Providers)) {
		p := s.engine.Providers[name]
		v := coffersdk.Provider{Name: name, Title: p.Title, Origin: p.Origin, Kinds: []string{coffersdk.KindToken}}
		for _, n := range s.engine.Names() {
			if a := s.engine.Action(n); a.Provider == name {
				v.Actions = append(v.Actions, describe(a))
			}
		}
		out = append(out, v)
	}
	return out
}
