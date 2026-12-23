package coffer

import (
	"context"
	"slices"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/internal/action"
	coffersdk "github.com/luminyra/coffer/sdk"
)

// constraints are the values a grant allows, by scope parameter.
type constraints map[string][]coffersdk.ScopeValue

// allows reports whether params stay within c. A scope parameter that c
// does not list allows nothing.
func (c constraints) allows(a *action.Action, params action.Params) bool {
	scopes := a.Scopes()
	for _, name := range scopes {
		value, ok := params[name].(string)
		if !ok || !slices.ContainsFunc(c[name], func(v coffersdk.ScopeValue) bool { return v.Value == value }) {
			return false
		}
	}
	return len(scopes) > 0
}

// permit is a grant that is in force, with its credential.
type permit struct {
	ID             string
	Grantor        string
	Action         string
	Credential     string
	CredentialName string
	Constraints    cask.JSON[constraints]
	Approval       bool
	ExpiresAt      time.Time
}

// inForce says that the grant g works: it is neither revoked nor expired,
// and its credential c, with the current version v, is neither disabled nor
// expired. clock_timestamp, unlike now, moves on while a transaction waits.
const inForce = `g.revoked_at IS NULL AND g.expires_at > clock_timestamp() AND c.disabled_at IS NULL
  AND (v.expires_at IS NULL OR v.expires_at > clock_timestamp())`

// permits returns the grants in force that let c perform a, or anything
// when a is nil: those for the action's present version, the ones without
// approval first, then the ones that last longest.
func (s *Server) permits(ctx context.Context, c caller, a *action.Action) ([]permit, error) {
	name := ""
	if a != nil {
		name = a.Name()
	}
	rows, err := s.db.List[struct {
		permit
		ActionVersion int64
	}](ctx, `SELECT g.id::text, g.grantor, g.action, g.action_version, c.id::text AS credential, c.name AS credential_name,
  g.constraints, g.approval, g.expires_at
  FROM grants g JOIN credentials c ON c.id = g.credential AND c.tenant = g.tenant
  JOIN credential_versions v ON v.credential = c.id AND v.version = c.current_version
  WHERE g.tenant = @tenant AND g.subject = @caller AND (@name = '' OR g.action = @name) AND `+inForce+`
  ORDER BY g.approval, g.expires_at DESC, g.id`, cask.Args{"tenant": c.tenant, "caller": c.ID, "name": name})
	if err != nil {
		return nil, err
	}
	var out []permit
	for _, r := range rows {
		if known := s.engine.Action(r.Action); known != nil && known.Version == r.ActionVersion {
			out = append(out, r.permit)
		}
	}
	return out, nil
}
