package domain

import "strings"

// Principal kinds matching Ward.
const (
	KindUser    = "user"
	KindMachine = "machine"
	// MaxPrincipals is the maximum number of principal IDs looked up at once.
	MaxPrincipals = 50
)

// Principal is a user or machine known to the identity service.
type Principal struct {
	ID          string
	Kind        string
	Name        string
	App         string
	Org         string
	Owner       string
	OwnerActive bool
	MachineKind string
	Active      bool
	Manager     bool
	Agent       bool
}

// Caller is who makes a request, as the identity service knew them when it arrived.
type Caller struct {
	Principal
	Tenant string
	Token  string
}

// WhoAmI is who calls, for the console: which organization their token speaks
// for, and whether they manage its credentials. It grants nothing, as every
// endpoint checks for itself.
type WhoAmI struct {
	ID           string `json:"id"`
	Name         string `json:"name,omitzero"`
	Organization string `json:"organization_id,omitzero"`
	Manager      bool   `json:"manager"`
}

// NewWhoAmI returns the console identity summary for c.
func NewWhoAmI(c Caller) WhoAmI {
	return WhoAmI{
		ID:           c.ID,
		Name:         Legible(c.Name),
		Organization: c.Org,
		Manager:      Manages(c.Principal),
	}
}

// TenantOf returns the tenant that p acts in: its organization, or else the
// user, for a machine the one who owns it. A machine that only an app owns
// has none.
func TenantOf(p Principal) string {
	switch {
	case p.App == "":
		return ""
	case p.Org != "":
		return p.App + "/org/" + p.Org
	case p.Kind == KindUser && p.ID != "":
		return p.App + "/user/" + p.ID
	case p.Kind == KindMachine && p.Owner != "":
		return p.App + "/user/" + p.Owner
	}
	return ""
}

// AppOf returns the app of a tenant.
func AppOf(tenant string) string {
	app, _, _ := strings.Cut(tenant, "/")
	return app
}

// Manages reports whether p may manage credentials, make grants and decide
// about invocations. Machines and accounts with the agent role never may,
// whatever other roles they hold: whoever steers an agent must not be able
// to approve what it asks for.
func Manages(p Principal) bool {
	return p.Active && p.Kind == KindUser && p.Manager && !p.Agent
}

// Invokes reports whether p may invoke actions under grants.
func Invokes(p Principal) bool {
	return p.Active && (p.Kind == KindMachine || p.Kind == KindUser && p.Agent)
}
