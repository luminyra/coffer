package domain

import (
	"slices"
	"time"

	coffersdk "github.com/luminyra/coffer/sdk/go"
)

const (
	MaxGrantTime   = 90 * 24 * time.Hour
	MaxScopeValues = 20

	// UnattendedWarning is the warning on a grant to write without approval.
	UnattendedWarning = "Nobody sees what the subject writes with this grant before it is sent. It is published as the owner of the credential, and what a bot or a workflow of the repository does on a comment or an issue, such as deploying or merging, happens too."
)

// Constraints are the values a grant allows, by scope parameter.
type Constraints map[string][]coffersdk.ScopeValue

// Allows reports whether params stay within c for the given scope parameters.
// A scope parameter that c does not list allows nothing.
func (c Constraints) Allows(scopes []string, params map[string]any) bool {
	for _, name := range scopes {
		value, ok := params[name].(string)
		if !ok || !slices.ContainsFunc(c[name], func(v coffersdk.ScopeValue) bool { return v.Value == value }) {
			return false
		}
	}
	return len(scopes) > 0
}

// Permit is a grant that is in force, with its credential.
type Permit struct {
	ID             string
	Grantor        string
	Action         string
	Credential     string
	CredentialName string
	Constraints    Constraints
	Approval       bool
	ExpiresAt      time.Time
}

// GrantFilter narrows the list of grants. Empty fields do not.
type GrantFilter struct {
	Subject    string
	Credential string
}
