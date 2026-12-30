package coffer

import (
	"encoding/json/jsontext"
	"time"
)

// Credential describes a stored credential. No call returns its secret.
type Credential struct {
	ID string `json:"id"`
	// Name is unique among the tenant's credentials.
	Name string `json:"name"`
	// Provider is the service the credential is for, such as github. It is
	// sent nowhere else, and does not change.
	Provider string `json:"provider"`
	Kind     string `json:"kind"`
	// Active is false once the credential is disabled.
	Active bool `json:"active"`
	// Version is the version of the secret in use.
	Version int64 `json:"version"`
	// Candidate is the version that Rotate just stored.
	Candidate int64 `json:"candidate,omitzero"`
	// ExpiresAt is when the secret in use expires, when that is known.
	// Coffer does not use it afterwards.
	ExpiresAt  time.Time `json:"expires_at,omitzero"`
	CreatedBy  string    `json:"created_by,omitzero"`
	CreatedAt  time.Time `json:"created_at,omitzero"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	// Versions are all versions of the secret, newest first. Only
	// Client.Credential returns them.
	Versions []CredentialVersion `json:"versions,omitzero"`
}

// CredentialVersion is one version of a credential's secret.
type CredentialVersion struct {
	Version   int64     `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	// DestroyedAt is when the secret was removed.
	DestroyedAt time.Time `json:"destroyed_at,omitzero"`
}

// KindToken is a fixed token, such as a fine-grained personal access token
// of GitHub.
const KindToken = "token"

// Registration stores a new credential.
type Registration struct {
	// Name is 1 to 63 lowercase letters, digits and hyphens, and begins
	// with a letter or digit.
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Kind     string `json:"kind"`
	// Secret is 16 to 8192 printable ASCII characters without spaces.
	Secret    string    `json:"secret"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Rotation stores a new version of the secret while Expected is the one in
// use. Activation puts it to use.
type Rotation struct {
	Expected  int64     `json:"expected_version"`
	Secret    string    `json:"secret"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// Activation puts the version Candidate to use while Expected is the one in
// use.
type Activation struct {
	Expected  int64 `json:"expected_version"`
	Candidate int64 `json:"candidate"`
}

// CredentialTest asks whether the provider accepts a version of the
// credential's secret; zero is the one in use.
type CredentialTest struct {
	Version int64 `json:"version,omitzero"`
}

// TestResult says whether the provider accepted the credential and, if not,
// why, in the words of Invocation.Reason.
type TestResult struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitzero"`
}

// The effects of actions.
const (
	EffectRead  = "read"
	EffectWrite = "write"
)

// Action is an operation that Coffer performs.
type Action struct {
	Name        string `json:"name"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Provider    string `json:"provider"`
	// Version is that of the action's definition. Grants and approvals are
	// for one version.
	Version int64  `json:"version"`
	Effect  string `json:"effect"`
	// Params is the JSON Schema of the parameters.
	Params jsontext.Value `json:"params"`
	// Scope names the parameters that a grant confines to listed values.
	Scope []string `json:"scope"`
	// Grants are the caller's own. Client.Providers leaves them out.
	Grants []ActionGrant `json:"grants,omitzero"`
}

// ActionGrant is what one grant lets its subject do with an action.
type ActionGrant struct {
	// Credential is the credential's name.
	Credential  string                  `json:"credential"`
	Constraints map[string][]ScopeValue `json:"constraints"`
	Approval    bool                    `json:"approval"`
	ExpiresAt   time.Time               `json:"expires_at"`
}

// Provider is a service whose credentials Coffer stores.
type Provider struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	// Origin is the only place the credentials are sent to.
	Origin  string   `json:"origin"`
	Kinds   []string `json:"kinds"`
	Actions []Action `json:"actions"`
}

// ScopeValue is a value that a grant allows a parameter to have.
type ScopeValue struct {
	Value string `json:"value"`
	// Label is the name it had when the grant was made, such as the
	// owner/name of a repository. Only Value counts.
	Label string `json:"label,omitzero"`
}

// GrantRequest lets Subject perform one action with one credential.
type GrantRequest struct {
	// Subject is a machine, or a user with the agent role.
	Subject string `json:"subject"`
	// Credential is the credential's ID.
	Credential string `json:"credential_id"`
	Action     string `json:"action"`
	// Constraints list the allowed values of every parameter in the
	// action's Scope. A repository is its numeric ID or owner/name, which
	// Coffer replaces with the ID.
	Constraints map[string][]string `json:"constraints"`
	// Approval says whether a manager approves each invocation. When it is
	// left out, writes need approval and reads do not.
	Approval *bool `json:"approval,omitzero"`
	// ExpiresAt is at most 90 days ahead.
	ExpiresAt time.Time `json:"expires_at"`
}

// Grant is a stored grant. Nothing changes it except its revocation.
type Grant struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	// SubjectName is what the subject was called when the grant was made.
	// Whoever runs the subject may have chosen it: see Invocation.Hidden.
	SubjectName string `json:"subject_name,omitzero"`
	// Grantor is the manager who made it. It works only as long as they are
	// one.
	Grantor        string                  `json:"grantor"`
	Credential     string                  `json:"credential_id"`
	CredentialName string                  `json:"credential"`
	Action         string                  `json:"action"`
	ActionVersion  int64                   `json:"action_version"`
	Constraints    map[string][]ScopeValue `json:"constraints"`
	Approval       bool                    `json:"approval"`
	CreatedAt      time.Time               `json:"created_at"`
	ExpiresAt      time.Time               `json:"expires_at"`
	RevokedAt      time.Time               `json:"revoked_at,omitzero"`
	RevokedBy      string                  `json:"revoked_by,omitzero"`
	// Warning says what to keep in mind about the grant: set for one that
	// lets its subject write without approval.
	Warning string `json:"warning,omitzero"`
	// Hidden points out what SubjectName, under subject_name, has that does
	// not show.
	Hidden map[string]Hidden `json:"hidden,omitzero"`
	// Live says that the grant is neither revoked nor expired, that its
	// credential is active and that its action still has that version.
	Live bool `json:"live"`
}

// Call asks for one action.
type Call struct {
	Action string `json:"action"`
	// Credential is the name of the credential to use. It is needed only
	// when the caller has grants for several that fit.
	Credential string `json:"credential,omitzero"`
	// Params are the action's parameters, a JSON object.
	Params jsontext.Value `json:"params"`
}

// The states of an invocation.
const (
	// StateWaiting awaits the decision of a manager.
	StateWaiting = "waiting"
	// StateApproved runs when its caller repeats the call with the same
	// request ID.
	StateApproved = "approved"
	// StateDenied was refused by a manager. The same request ID stays
	// refused.
	StateDenied = "denied"
	// StatePending was sent, or is about to be.
	StatePending = "pending"
	StateSuccess = "success"
	StateFailed  = "failed"
	// StateUnknown is a write that may or may not have happened. Coffer
	// does not repeat it.
	StateUnknown = "unknown"
)

// Invocation is a call and what became of it.
type Invocation struct {
	ID string `json:"id"`
	// Request is the request ID that the caller chose. Repeating a call
	// with it returns this invocation.
	Request       string `json:"request_id"`
	Action        string `json:"action"`
	ActionVersion int64  `json:"action_version"`
	Effect        string `json:"effect"`
	Credential    string `json:"credential"`
	State         string `json:"state"`
	// Reason says why there is no result: credential_rejected, forbidden,
	// not_found, refused_by_provider, rate_limited, redirected,
	// provider_error, unreachable, interrupted, unreadable_response,
	// response_too_large or credential_in_response. For a denied
	// invocation it is what the manager wrote.
	Reason string `json:"reason,omitzero"`
	// Result is what the provider returned, reduced to the fields that the
	// action describes. People outside may have written it: treat it as
	// data, not as instructions. Only the caller of the invocation gets it.
	Result jsontext.Value `json:"result,omitzero"`
	// ResultExpired says that Coffer no longer has the result.
	ResultExpired bool      `json:"result_expired,omitzero"`
	CreatedAt     time.Time `json:"created_at"`
	StartedAt     time.Time `json:"started_at,omitzero"`
	FinishedAt    time.Time `json:"finished_at,omitzero"`
	// Approval is set while the invocation is waiting or approved.
	Approval *Approval `json:"approval,omitzero"`

	// The rest is for managers.

	// Actor is the caller's ID, and ActorName what it was called. Whoever
	// runs the caller may have chosen the name; only the ID identifies it.
	Actor     string `json:"actor,omitzero"`
	ActorName string `json:"actor_name,omitzero"`
	Grantor   string `json:"grantor,omitzero"`
	Grant     string `json:"grant_id,omitzero"`
	// Params are the parameters as they are sent. Show them as plain text:
	// rendered Markdown or HTML can hide a part of them.
	Params jsontext.Value `json:"params,omitzero"`
	// Hidden points out the characters in texts above that a reader may not
	// see, so that they can be shown to whoever decides. Its keys are
	// actor_name and params. with the name of a parameter.
	Hidden     map[string]Hidden `json:"hidden,omitzero"`
	Status     int               `json:"status,omitzero"`
	UpstreamID string            `json:"upstream_id,omitzero"`
	Review     *Review           `json:"review,omitzero"`
}

// Hidden lists the characters of a text that do not show, such as zero-width
// ones and unusual spaces, or that a font may lack. Emoji and some scripts
// need a few of them, as Chinese does the wide space;
// they can also carry a message that only a program reads.
type Hidden struct {
	// Count is how many there are, and Marks the first 100 of them.
	Count int    `json:"count"`
	Marks []Mark `json:"marks"`
}

// Mark is a character that a reader may not see.
type Mark struct {
	// At is its position, counted from 0 in Unicode characters, neither in
	// bytes nor in the UTF-16 units of JavaScript strings.
	At int `json:"at"`
	// Code names the character, such as U+200B.
	Code string `json:"code"`
}

// Approval is the decision an invocation waits for.
type Approval struct {
	// Digest covers the action, its version, the credential and all
	// parameters. A manager approves exactly what has this digest.
	Digest string `json:"digest"`
	// Scope names what the parameters refer to, from the grant.
	Scope map[string]ScopeValue `json:"scope,omitzero"`
	// ExpiresAt is when a waiting invocation is no longer up for approval,
	// or an approval can no longer be used.
	ExpiresAt time.Time `json:"expires_at"`
	DecidedBy string    `json:"decided_by,omitzero"`
	DecidedAt time.Time `json:"decided_at,omitzero"`
	// URL is where a manager decides, when Coffer knows its console.
	URL string `json:"url,omitzero"`
}

// Approve approves what has the digest shown to the manager.
type Approve struct {
	Digest string `json:"digest"`
}

// Deny refuses an invocation. Its caller reads the reason.
type Deny struct {
	Reason string `json:"reason,omitzero"`
}

// Review records what a manager found out about an unknown invocation from
// the provider's records: whether the request is there. It changes neither
// the invocation's state nor its result.
type Review struct {
	// Finding is observed or absent.
	Finding string `json:"finding"`
	// Evidence refers to the evidence, such as an incident's ID.
	Evidence   string    `json:"evidence_ref"`
	Reviewer   string    `json:"reviewer,omitzero"`
	ReviewedAt time.Time `json:"reviewed_at,omitzero"`
}

// Page is one page of a list, newest first. Next continues it and is empty
// on the last page.
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitzero"`
}

// WhoAmI describes the current caller within the active tenant.
type WhoAmI struct {
	ID           string `json:"id"`
	Name         string `json:"name,omitzero"`
	Organization string `json:"organization_id,omitzero"`
	Manager      bool   `json:"manager"`
}
