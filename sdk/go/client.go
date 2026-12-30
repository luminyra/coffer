package coffer

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/luminyra/wake"
)

// The errors a call returns, mapped from Coffer's HTTP status. A call
// that cannot reach Coffer, or whose response cannot be read, returns
// ErrUnavailable wrapping the cause, such as context.Canceled.
var (
	ErrDenied   = errors.New("coffer: permission denied")
	ErrConflict = errors.New("coffer: conflict")
	ErrInvalid  = errors.New("coffer: invalid request")
	// ErrLimited says that the caller or the credential made too many
	// requests, or that too many invocations wait for approval.
	ErrLimited     = errors.New("coffer: too many requests")
	ErrUnavailable = errors.New("coffer: service unavailable")
)

// Client calls Coffer. It is safe for concurrent use.
type Client struct {
	base string
	http *http.Client
}

// New calls Coffer at base, an https origin, or an http one on loopback.
// Redirects are never followed.
func New(base string) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return nil, ErrInvalid
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")) {
		return nil, ErrInvalid
	}
	return &Client{strings.TrimSuffix(base, "/"), &http.Client{Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// NewWithClient calls Coffer at origin, http or https, with client, which
// secures the calls, such as a client with a github.com/luminyra/seal/workload
// identity's mutual TLS. Register and Rotate send secrets and every call
// sends a bearer token, so use an http origin only on loopback or when
// something below client, such as a service mesh, encrypts the connection.
// Redirects are never followed.
func NewWithClient(origin string, client *http.Client) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || client == nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Path != "" && u.Path != "/" || u.Scheme != "https" && u.Scheme != "http" {
		return nil, ErrInvalid
	}
	own := *client
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{strings.TrimSuffix(origin, "/"), &own}, nil
}

// send makes a request. path is under /v1/ and holds only what the methods
// below put there: constants, checked IDs and an encoded query.
func (c *Client) send(ctx context.Context, token, method, path, key string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/v1/"+path, body)
	if err != nil {
		return ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusAccepted {
		if err := json.UnmarshalRead(io.LimitReader(res.Body, 8<<20), out); err != nil {
			return fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil
	}
	kind := ErrUnavailable
	switch res.StatusCode {
	case http.StatusBadRequest:
		kind = ErrInvalid
	case http.StatusConflict:
		kind = ErrConflict
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound:
		kind = ErrDenied
	case http.StatusTooManyRequests:
		kind = ErrLimited
	}
	var problem struct {
		Detail string `json:"detail"`
	}
	if json.UnmarshalRead(io.LimitReader(res.Body, 64<<10), &problem) == nil && problem.Detail != "" {
		return fmt.Errorf("%w: %s", kind, problem.Detail)
	}
	return kind
}

// with sends a request about the thing with an ID; {id} in path is its
// place.
func (c *Client) with(ctx context.Context, token, method, path, id string, in, out any) error {
	uid, err := uuid.Parse(id)
	if err != nil || uid.String() != id {
		return ErrInvalid
	}
	return c.send(ctx, token, method, strings.Replace(path, "{id}", id, 1), "", in, out)
}

// Me returns the caller's identity and management rights.
func (c *Client) Me(ctx context.Context, token string) (out WhoAmI, err error) {
	err = c.send(ctx, token, http.MethodGet, "me", "", nil, &out)
	return
}

// Actions returns the actions that the caller, an agent, has grants for.
func (c *Client) Actions(ctx context.Context, token string) (out []Action, err error) {
	err = c.send(ctx, token, http.MethodGet, "actions", "", nil, &out)
	return
}

// Invoke performs an action, or puts it up for approval. requestID, 1 to
// 100 letters, digits, hyphens and underscores, names the call: repeating
// it with the same ID returns the same invocation and never sends a second
// request to the provider. A read may leave it empty.
//
// Look at the State of the invocation. While it is StateWaiting, make the
// same call again later: once a manager has approved it, that call performs
// it.
func (c *Client) Invoke(ctx context.Context, token, requestID string, in Call) (out Invocation, err error) {
	err = c.send(ctx, token, http.MethodPost, "invocations", requestID, in, &out)
	return
}

// Invocation returns an invocation: to its caller with the result, and to
// managers with the parameters.
func (c *Client) Invocation(ctx context.Context, token, id string) (out Invocation, err error) {
	err = c.with(ctx, token, http.MethodGet, "invocations/{id}", id, nil, &out)
	return
}

// Paging selects a page of a list.
type Paging struct {
	// Cursor is Page.Next of the page before; empty starts with the newest.
	Cursor string
	// Limit is at most 200; zero means 50.
	Limit int
}

func (p Paging) query(filters ...string) string {
	v := url.Values{}
	if p.Cursor != "" {
		v.Set("cursor", p.Cursor)
	}
	if p.Limit > 0 {
		v.Set("limit", strconv.Itoa(p.Limit))
	}
	for i := 0; i < len(filters); i += 2 {
		if filters[i+1] != "" {
			v.Set(filters[i], filters[i+1])
		}
	}
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
}

// The remaining calls are for managers: people with ward's credential
// manager role, never machines.

// Providers returns the providers and all their actions.
func (c *Client) Providers(ctx context.Context, token string) (out []Provider, err error) {
	err = c.send(ctx, token, http.MethodGet, "providers", "", nil, &out)
	return
}

// Register stores a new credential. Repeating requestID with the same
// content returns the same credential.
func (c *Client) Register(ctx context.Context, token, requestID string, in Registration) (out Credential, err error) {
	err = c.send(ctx, token, http.MethodPost, "credentials", requestID, in, &out)
	return
}

// Credentials lists the credentials.
func (c *Client) Credentials(ctx context.Context, token string, p Paging) (out Page[Credential], err error) {
	err = c.send(ctx, token, http.MethodGet, "credentials"+p.query(), "", nil, &out)
	return
}

// Credential returns a credential with its versions.
func (c *Client) Credential(ctx context.Context, token, id string) (out Credential, err error) {
	err = c.with(ctx, token, http.MethodGet, "credentials/{id}", id, nil, &out)
	return
}

// Rotate stages a new version. Each call stages one: repeating it after a
// lost response stages another, and Activate picks the one to use.
func (c *Client) Rotate(ctx context.Context, token, id string, in Rotation) (out Credential, err error) {
	err = c.with(ctx, token, http.MethodPost, "credentials/{id}/versions", id, in, &out)
	return
}

// Activate makes a staged version the one in use. It fails with
// ErrConflict once the expected version is no longer in use. Approvals
// given before are void.
func (c *Client) Activate(ctx context.Context, token, id string, in Activation) (out Credential, err error) {
	err = c.with(ctx, token, http.MethodPost, "credentials/{id}/activate", id, in, &out)
	return
}

// Disable stops all use of the credential, for good.
func (c *Client) Disable(ctx context.Context, token, id string) (out Credential, err error) {
	err = c.with(ctx, token, http.MethodPost, "credentials/{id}/disable", id, nil, &out)
	return
}

// Test asks the provider whether it accepts a version of the credential,
// such as a staged one before Activate.
func (c *Client) Test(ctx context.Context, token, id string, in CredentialTest) (out TestResult, err error) {
	err = c.with(ctx, token, http.MethodPost, "credentials/{id}/test", id, in, &out)
	return
}

// Destroy removes the secret of a version that is not in use, or of any
// version of a disabled credential.
func (c *Client) Destroy(ctx context.Context, token, id string, version int64) (out Credential, err error) {
	err = c.with(ctx, token, http.MethodPost, "credentials/{id}/versions/"+strconv.FormatInt(version, 10)+"/destroy", id, nil, &out)
	return
}

// Grant lets an agent perform an action. Repeating requestID with the same
// content returns the same grant.
func (c *Client) Grant(ctx context.Context, token, requestID string, in GrantRequest) (out Grant, err error) {
	err = c.send(ctx, token, http.MethodPost, "grants", requestID, in, &out)
	return
}

// GrantFilter narrows a list of grants. Empty fields do not.
type GrantFilter struct {
	Subject string
	// Credential is the credential's ID.
	Credential string
}

// Grants lists the grants, including those that ended.
func (c *Client) Grants(ctx context.Context, token string, f GrantFilter, p Paging) (out Page[Grant], err error) {
	err = c.send(ctx, token, http.MethodGet, "grants"+p.query("subject", f.Subject, "credential_id", f.Credential), "", nil, &out)
	return
}

// Revoke ends a grant at once.
func (c *Client) Revoke(ctx context.Context, token, id string) (out Grant, err error) {
	err = c.with(ctx, token, http.MethodPost, "grants/{id}/revoke", id, nil, &out)
	return
}

// Approvals lists the invocations that wait for a decision.
func (c *Client) Approvals(ctx context.Context, token string, p Paging) (out Page[Invocation], err error) {
	err = c.send(ctx, token, http.MethodGet, "approvals"+p.query(), "", nil, &out)
	return
}

// Approve lets the invocation with an ID run once, within 30 minutes. digest
// is the one of the Approval that was shown to the manager.
func (c *Client) Approve(ctx context.Context, token, id, digest string) (out Invocation, err error) {
	err = c.with(ctx, token, http.MethodPost, "approvals/{id}/approve", id, Approve{digest}, &out)
	return
}

// Deny refuses an invocation, or takes an approval back that was not used
// yet. The agent reads the reason.
func (c *Client) Deny(ctx context.Context, token, id, reason string) (out Invocation, err error) {
	err = c.with(ctx, token, http.MethodPost, "approvals/{id}/deny", id, Deny{reason}, &out)
	return
}

// InvocationFilter narrows a list of invocations. Empty fields do not.
type InvocationFilter struct {
	Actor, Action, State string
	// Unreviewed limits results to invocations without a review.
	Unreviewed bool
	// Credential is the credential's ID.
	Credential string
}

// Invocations lists the invocations, without their results.
func (c *Client) Invocations(ctx context.Context, token string, f InvocationFilter, p Paging) (out Page[Invocation], err error) {
	var reviewed string
	if f.Unreviewed {
		reviewed = "false"
	}
	query := p.query("actor", f.Actor, "action", f.Action, "state", f.State, "credential_id", f.Credential, "reviewed", reviewed)
	err = c.send(ctx, token, http.MethodGet, "invocations"+query, "", nil, &out)
	return
}

// Resolve records a review of an unknown invocation.
func (c *Client) Resolve(ctx context.Context, token, id string, finding, evidence string) (out Invocation, err error) {
	err = c.with(ctx, token, http.MethodPost, "invocations/{id}/resolve", id, Review{Finding: finding, Evidence: evidence}, &out)
	return
}

// Audit returns a page of the audit. q's Stream is ignored: a manager sees
// the audit of their own tenant.
func (c *Client) Audit(ctx context.Context, token string, q wake.Query) (out wake.Page, err error) {
	v := url.Values{}
	for name, value := range map[string]string{
		"actor_kind": string(q.ActorKind), "actor": q.ActorID, "on_behalf_of": q.OnBehalfOfID, "resource_type": q.ResourceType,
		"resource_id": q.ResourceID, "action": q.Action, "outcome": string(q.Outcome), "request_id": q.RequestID, "cursor": q.Cursor,
	} {
		if value != "" {
			v.Set(name, value)
		}
	}
	if !q.Since.IsZero() {
		v.Set("since", q.Since.Format(time.RFC3339Nano))
	}
	if !q.Until.IsZero() {
		v.Set("until", q.Until.Format(time.RFC3339Nano))
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Ascending {
		v.Set("order", "asc")
	}
	err = c.send(ctx, token, http.MethodGet, "audit?"+v.Encode(), "", nil, &out)
	return
}
