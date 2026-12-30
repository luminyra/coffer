// Package application implements coffer's CQS use cases (16 writ.Commands
// and pure read Queries) and defines the outbound ports implemented by adapters.
package application

import (
	"context"
	json "encoding/json/v2"
	"time"

	"github.com/luminyra/coffer/internal/domain"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/wake"
)

// Principals is the identity service's response for a caller and optional IDs.
type Principals struct {
	Caller     domain.Principal
	Principals map[string]domain.Principal
}

// Identity answers who holds a token and what is currently true of the given principals.
type Identity interface {
	Principals(ctx context.Context, token string, ids ...string) (Principals, error)
}

// ReaderCache briefly caches read-only caller lookups keyed by token hash.
type ReaderCache interface {
	Get(ctx context.Context, token string) (domain.Caller, error)
}

// Sealer encrypts, decrypts, and reseals secrets and invocation results.
type Sealer interface {
	SealSecret(tenant, id, provider, kind string, version int64, secret string) string
	OpenSecret(tenant, id, provider, kind string, version int64, ciphertext string) (string, error)
	SealResult(tenant, id string, result string) string
	OpenResult(tenant, id string, ciphertext string) (string, error)
	ResealSecret(tenant, id, provider, kind string, version int64, ciphertext string) (sealed string, stale bool, err error)
	ResealResult(tenant, id string, ciphertext string) (sealed string, stale bool, err error)
}

// RateLimiter bounds per-key request rates.
type RateLimiter interface {
	Allow(key string) bool
}

// Auditor records non-transactional audit events, queries audit streams, and verifies hash chains.
type Auditor interface {
	Record(ctx context.Context, entry domain.AuditEntry) error
	Query(ctx context.Context, q wake.Query) (wake.Page, error)
	VerifyAll(ctx context.Context) (int64, error)
}

// ActionParams are validated action parameters: strings, int64s and booleans.
type ActionParams map[string]any

// Canonical returns the parameters as deterministic JSON for digests and storage.
func (p ActionParams) Canonical() []byte {
	b, err := json.Marshal(map[string]any(p), json.Deterministic(true))
	if err != nil {
		panic("application: " + err.Error())
	}
	return b
}

// ProviderInfo describes a configured external provider.
type ProviderInfo struct {
	Name   string
	Title  string
	Origin string
}

// Action describes one operation in the compiled action catalog.
type Action interface {
	Name() string
	Title() string
	Description() string
	Provider() string
	Version() int64
	Effect() domain.ActionEffect
	Scopes() []string
	Schema() map[string]any
	Bind(raw []byte) (ActionParams, error)
	Resolvable(param, value string) bool
}

// ActionRunner provides access to the action catalog and executes external provider calls.
type ActionRunner interface {
	ProviderNames() []string
	Provider(name string) (ProviderInfo, bool)
	ActionNames() []string
	Action(name string) Action
	Do(ctx context.Context, a Action, params ActionParams, secret string) domain.ActionOutcome
	Check(ctx context.Context, provider, secret string) string
	Resolve(ctx context.Context, a Action, param, value, secret string) (id, label, reason string)
}

// Persistence DTOs exchanged between application and the persistence adapter.

// CredentialRecord is a read projection of a credential row.
type CredentialRecord struct {
	ID, Name, Provider, Kind string
	Active                   bool
	Version                  int64
	ExpiresAt                time.Time
	CreatedBy                string
	CreatedAt                time.Time
	LastUsedAt               time.Time
}

// GrantRequestMatch holds the existing grant ID and digest for an idempotency key.
type GrantRequestMatch struct {
	ID            string
	RequestDigest []byte
}

// NewGrant is the payload inserted into grants.
type NewGrant struct {
	ID, Tenant, Subject, SubjectName, Grantor string
	RequestID                                 string
	RequestDigest                             []byte
	Credential, Action                        string
	ActionVersion                             int64
	Constraints                               domain.Constraints
	Approval                                  bool
	ExpiresAt                                 time.Time
}

// GrantRecord is a read projection of a grant row.
type GrantRecord struct {
	ID, Subject, SubjectName, Grantor string
	Credential, CredentialName        string
	Action                            string
	ActionVersion                     int64
	Constraints                       domain.Constraints
	Approval                          bool
	CreatedAt, ExpiresAt              time.Time
	RevokedAt                         time.Time
	RevokedBy                         string
	Live                              bool
}

// PermitRecord is an in-force grant row paired with its action version.
type PermitRecord struct {
	domain.Permit
	ActionVersion int64
}

// PriorInvocation records what an earlier call with the same request key used.
type PriorInvocation struct {
	Credential string
	Grant      string
	Approver   string
}

// NewInvocation is the payload inserted when submitting an invocation.
type NewInvocation struct {
	ID, Tenant, Actor, ActorName, ActorOwner string
	RequestID, Action                        string
	ActionVersion                            int64
	Effect, Credential                       string
	Version                                  int64
	GrantID, Grantor                         string
	Params, Digest, State                    string
	Started                                  bool
}

// StoredInvocation is the locked state of an invocation continued by request key.
type StoredInvocation struct {
	ID, State, Digest, Grant, Approver string
	Version                            int64
	Usable                             bool
}

// DecideTarget is the locked invocation state checked during approval/denial.
type DecideTarget struct {
	State, Digest, Request, Action, Credential, Params string
}

// InvocationRecord is a read projection of an invocation row with approval and review fields.
type InvocationRecord struct {
	ID, Request, Action, Effect, Credential, State, Reason string
	ActionVersion                                          int64
	CreatedAt                                              time.Time
	StartedAt, FinishedAt                                  time.Time
	Result                                                 string
	ResultExpired                                          bool
	Actor, ActorName, Grantor, Grant, Params, UpstreamID   string
	Status                                                 int
	Constraints                                            domain.Constraints
	Digest, DecidedBy                                      string
	ApprovalExpiresAt, DecidedAt                           time.Time
	Finding, Evidence, Reviewer                            string
	ReviewedAt                                             time.Time
}

// ApprovalEventRecord holds the database state needed to emit a domain.ApprovalChanged event.
type ApprovalEventRecord struct {
	ID                                                                             string
	Tenant, Actor, ActorOwner, Grantor, Action, Effect, Credential, CredentialName string
	RequestedAt, ExpiresAt, Now                                                    time.Time
	DecidedBy                                                                      string
	DecidedAt                                                                      time.Time
}

// SweptInvocation is a timed-out pending invocation settled by Sweep.
type SweptInvocation struct {
	ID, Tenant, Request, State, Action string
}

// LapsedApproval is an expired approval marked by LapseApprovals.
type LapsedApproval struct {
	ID   string
	Open bool
}

// RekeyItem is a sealed secret or invocation result scanned during Rekey.
type RekeyItem struct {
	ID, Tenant, Provider, Kind, Ciphertext string
	Version                                int64
}

// DisabledCredential records a credential disabled during principal/app removal.
type DisabledCredential struct {
	ID, Tenant string
}

// DestroyedVersion records a credential version destroyed during principal/app removal.
type DestroyedVersion struct {
	ID, Tenant string
	Version    int64
}

// RemovedGrant records a grant deleted or revoked during principal/app removal.
type RemovedGrant struct {
	ID, Tenant, Subject string
}

// RemovedInvocation records an open invocation deleted during principal/app removal.
type RemovedInvocation struct {
	ID, Tenant, Request, Action string
}

// ClearedResults records cleared result counts per tenant during principal/app removal.
type ClearedResults struct {
	Tenant string
	Count  int
}

// RemovedData collects everything deleted/revoked/destroyed by RemovePrincipalData.
type RemovedData struct {
	Applied             bool
	DisabledCredentials []DisabledCredential
	DestroyedVersions   []DestroyedVersion
	DeletedGrants       []RemovedGrant
	RevokedGrants       []RemovedGrant
	CanceledApprovals   []ApprovalEventRecord
	DeletedInvocations  []RemovedInvocation
	ClearedResults      []ClearedResults
}

// Store is coffer's persistence outbound port. When called within a command
// transaction (carried in ctx), all operations join that transaction.
type Store interface {
	// Credentials
	CreateCredential(ctx context.Context, c *domain.Credential) (bool, error)
	FindRegisteredCredential(ctx context.Context, tenant, creator, registration string) (*domain.Credential, error)
	LockAndLoadCredential(ctx context.Context, id, tenant string) (*domain.Credential, error)
	FindCredential(ctx context.Context, id, tenant string) (*domain.Credential, error)
	SaveCredential(ctx context.Context, c *domain.Credential) error
	InsertCredentialVersion(ctx context.Context, credentialID string, version int64, ciphertext string, expires time.Time) error
	GetCredentialCiphertext(ctx context.Context, credentialID string, version int64) (string, error)
	DestroyCredentialVersion(ctx context.Context, credentialID string, version int64) (bool, error)
	TouchCredentialLastUsed(ctx context.Context, credentialID string) error
	ListCredentials(ctx context.Context, tenant string, p domain.Paging) ([]CredentialRecord, error)
	GetCredentialView(ctx context.Context, tenant, id string) (CredentialRecord, []coffersdk.CredentialVersion, error)

	// Grants & permits
	FindGrantByRequest(ctx context.Context, tenant, callerID, requestKey string) (GrantRequestMatch, bool, error)
	InsertGrant(ctx context.Context, g NewGrant) (bool, error)
	LockAndRevokeGrant(ctx context.Context, id, tenant, by string) (bool, error)
	GetGrantView(ctx context.Context, tenant, id string) (GrantRecord, error)
	ListGrants(ctx context.Context, tenant string, f domain.GrantFilter, p domain.Paging) ([]GrantRecord, error)
	ListActivePermits(ctx context.Context, tenant, callerID, actionName string) ([]PermitRecord, error)

	// Invocations & approvals
	FindPriorInvocation(ctx context.Context, tenant, callerID, requestKey string) (PriorInvocation, bool, error)
	LockGrantForSubmit(ctx context.Context, grantID, tenant, callerID string) error
	VerifyGrantInForce(ctx context.Context, grantID, credentialID, actionName string, actionVersion int64) error
	InsertInvocation(ctx context.Context, inv NewInvocation) (bool, error)
	LockInvocationByRequest(ctx context.Context, tenant, callerID, requestKey string) (StoredInvocation, error)
	UpdateInvocationForSubmit(ctx context.Context, id, state string, version int64, grantID, grantor, owner, params string) error
	CountOpenApprovals(ctx context.Context, tenant, callerID, excludeID string) (int, error)
	UpsertApproval(ctx context.Context, invocationID string, waitSeconds int64, permitExpires time.Time) error
	FinishInvocation(ctx context.Context, id, state, reason string, status int, upstreamID string, result *string, resultTTLSeconds int64) (bool, error)
	LockInvocationForDecide(ctx context.Context, id, tenant string) (DecideTarget, error)
	IsApprovalLive(ctx context.Context, invocationID string) (bool, error)
	RecordDecision(ctx context.Context, invocationID, decision, reason, decidedBy string, approvedSeconds int64) error
	LockInvocationForResolve(ctx context.Context, id, tenant string) (state, requestID string, err error)
	InsertInvocationReview(ctx context.Context, invocationID, reviewer, finding, evidence string) (bool, error)
	GetInvocationView(ctx context.Context, tenant, id, callerFilter string) (InvocationRecord, error)
	GetInvocationParamsRaw(ctx context.Context, tenant, id string) (string, error)
	ListInvocations(ctx context.Context, tenant string, f domain.InvocationFilter, p domain.Paging) ([]InvocationRecord, error)
	ListApprovals(ctx context.Context, tenant string, p domain.Paging) ([]InvocationRecord, error)
	GetApprovalEventRecord(ctx context.Context, invocationID string) (ApprovalEventRecord, error)

	// Upkeep, rekey & principal deletion
	SweepPendingInvocations(ctx context.Context, lostAfterSeconds int64) ([]SweptInvocation, error)
	LapseExpiredApprovals(ctx context.Context, batch int) ([]LapsedApproval, error)
	ListSecretBatchForRekey(ctx context.Context, afterID string, afterVersion int64, limit int) ([]RekeyItem, error)
	ListResultBatchForRekey(ctx context.Context, afterID string, limit int) ([]RekeyItem, error)
	ResealCredentialVersion(ctx context.Context, id string, version int64, stored, sealed string) (bool, error)
	ResealInvocationResult(ctx context.Context, id, stored, sealed string) (bool, error)
	CleanExpiredResults(ctx context.Context) (int64, error)
	CleanExpiredParams(ctx context.Context, paramsTTLSeconds int64) (int64, error)
	IsPrincipalKnown(ctx context.Context, app, id string) (bool, error)
	HasSeenApp(ctx context.Context, app string) (bool, error)
	ListActiveApps(ctx context.Context) ([]string, error)
	ListActivePrincipals(ctx context.Context, app string) ([]string, error)
	GetPrincipalHoldings(ctx context.Context, app, id string) (domain.Holdings, error)
	IsDeletedPrincipal(ctx context.Context, app, id string) (bool, error)
	RemovePrincipalData(ctx context.Context, app, id string, at time.Time, appWide bool) (RemovedData, error)
}
