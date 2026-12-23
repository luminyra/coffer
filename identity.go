package coffer

import (
	"context"
	"slices"
	"time"

	coffersdk "github.com/luminyra/coffer/sdk"
	"github.com/luminyra/memo"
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

// readersKept is how long who holds a token is remembered for the reads of
// managers. A page of the console makes several at once, and ward limits how
// often it is asked about one user.
const readersKept = 2 * time.Second

// newReaders remembers who makes the reads that only managers may, by token.
// Everything else, such as every change and every call of a machine, asks
// ward anew.
func newReaders(identify func(context.Context, string) (caller, error)) (*memo.Cache[string, caller], error) {
	return memo.New(memo.Config[string, caller]{Capacity: 1000, TTL: readersKept, LoadTimeout: 10 * time.Second,
		Loader: func(ctx context.Context, tokens []string) (map[string]caller, error) {
			out := make(map[string]caller, len(tokens))
			for _, token := range tokens {
				c, err := identify(ctx, token)
				if err != nil {
					return nil, err
				}
				out[token] = c
			}
			return out, nil
		}})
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

// vouch asks ward again about c and the owner of its machine, and about the
// grantors of permits and the approver. It returns the permits whose
// grantor still manages credentials in c's tenant, and whether the approver
// does. It is the last thing coffer does before it claims an invocation, so
// that a machine that was disabled, a key that was deleted or a role that
// was taken away counts at once.
//
// Ward lets a machine of an organization go on when its owner leaves it.
// Coffer does not: the owner may still hold the machine's key, and with it
// would go on using credentials of an organization that they left.
func (s *Server) vouch(ctx context.Context, c caller, permits []permit, approver string) (kept []permit, approved bool, err error) {
	var ids []string
	if approver != "" {
		ids = append(ids, approver)
	}
	owned := c.Org != "" && c.Owner != ""
	if owned && c.Owner != approver {
		ids = append(ids, c.Owner)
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
	if now.Caller.ID != c.ID || now.Caller.Owner != c.Owner || tenantOf(now.Caller) != c.tenant || !invokes(now.Caller) {
		return nil, false, coffersdk.ErrDenied
	}
	// Ward leaves out whoever is not a member of the organization.
	member := func(id string) (authz.Principal, bool) {
		p, ok := now.Principals[id]
		return p, ok && p.ID == id && p.Active && p.Kind == authz.KindUser && tenantOf(p) == c.tenant
	}
	if _, ok := member(c.Owner); owned && !ok {
		return nil, false, coffersdk.ErrDenied
	}
	vouches := func(id string) bool {
		p, ok := member(id)
		return ok && manages(p)
	}
	for _, p := range permits {
		if vouches(p.Grantor) {
			kept = append(kept, p)
		}
	}
	return kept, approver != "" && vouches(approver), nil
}
