package coffer

import (
	"context"
	"slices"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/wake"
	"github.com/luminyra/ward/authz"
)

// Identity answers who the holder of a token is and what is currently true
// of the principals with the given IDs. *authz.Client asks ward. It leaves
// out a principal that the caller may not know of, and fails when the token
// is not valid at this moment or when it cannot tell.
//
// This is all coffer asks of ward. What anyone may do with a credential is
// coffer's own to decide.
type Identity interface {
	Principals(ctx context.Context, token string, ids ...string) (authz.Principals, error)
}

// caller is who makes a request, as ward knew them when it arrived.
type caller struct {
	authz.Principal
	tenant, token string
}

// identify returns the caller that token belongs to. It fails for one who
// belongs to no tenant.
func (s *Server) identify(ctx context.Context, token string) (caller, error) {
	known, err := s.identity.Principals(ctx, token)
	if err != nil {
		return caller{}, err
	}
	c := caller{known.Caller, tenantOf(known.Caller), token}
	if !c.Active || c.ID == "" || c.tenant == "" {
		return caller{}, coffersdk.ErrDenied
	}
	return c, nil
}

// tenantOf returns the tenant that p acts in: its organization, or else the
// user, for a machine the one who owns it. A machine that only an app owns
// has none.
func tenantOf(p authz.Principal) string {
	switch {
	case p.App == "":
		return ""
	case p.Org != "":
		return p.App + "/org/" + p.Org
	case p.Kind == authz.KindUser && p.ID != "":
		return p.App + "/user/" + p.ID
	case p.Kind == authz.KindMachine && p.Owner != "":
		return p.App + "/user/" + p.Owner
	}
	return ""
}

// manages reports whether p may manage credentials, make grants and decide
// about invocations. Machines and accounts with the agent role never may,
// whatever other roles they hold: whoever steers an agent must not be able
// to approve what it asks for.
func manages(p authz.Principal) bool {
	return p.Active && p.Kind == authz.KindUser && p.Manager && !p.Agent
}

// invokes reports whether p may invoke actions under grants.
func invokes(p authz.Principal) bool {
	return p.Active && (p.Kind == authz.KindMachine || p.Kind == authz.KindUser && p.Agent)
}

// wakeActor returns c as the actor of an audit event.
func (c caller) wakeActor() wake.Actor {
	if invokes(c.Principal) {
		return wake.AgentActor(c.ID)
	}
	return wake.UserActor(c.ID)
}

// vouch asks ward again about c, and about the grantors of permits and the
// approver. It returns the permits whose grantor still manages credentials
// in c's tenant, and whether the approver does. It is the last thing coffer
// does before it claims an invocation, so that a machine that was disabled,
// a key that was deleted or a role that was taken away counts at once.
func (s *Server) vouch(ctx context.Context, c caller, permits []permit, approver string) (kept []permit, approved bool, err error) {
	var ids []string
	if approver != "" {
		ids = append(ids, approver)
	}
	for _, p := range permits {
		if !slices.Contains(ids, p.Grantor) && len(ids) < authz.MaxPrincipals {
			ids = append(ids, p.Grantor)
		}
	}
	now, err := s.identity.Principals(ctx, c.token, ids...)
	if err != nil {
		return nil, false, err
	}
	if now.Caller.ID != c.ID || tenantOf(now.Caller) != c.tenant || !invokes(now.Caller) {
		return nil, false, coffersdk.ErrDenied
	}
	vouches := func(id string) bool {
		p, ok := now.Principals[id]
		return ok && p.ID == id && manages(p) && tenantOf(p) == c.tenant
	}
	for _, p := range permits {
		if vouches(p.Grantor) {
			kept = append(kept, p)
		}
	}
	return kept, approver != "" && vouches(approver), nil
}
