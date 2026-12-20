package coffer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/luminyra/wake"
)

// Metadata describes a credential: whether it is active, its active
// version and, after Rotate, the staged candidate version.
type Metadata struct {
	ID        string `json:"id"`
	Active    bool   `json:"active"`
	Version   int64  `json:"version"`
	Candidate int64  `json:"candidate,omitempty"`
}

// Registration is the body of Register: the secret to store.
type Registration struct {
	Secret string `json:"secret"`
}

// Rotation stages Secret as a candidate version while Expected is still
// the active version.
type Rotation struct {
	Expected int64  `json:"expected_version"`
	Secret   string `json:"secret"`
}

// Activation makes Candidate the active version while Expected is still
// the active version.
type Activation struct {
	Expected  int64 `json:"expected_version"`
	Candidate int64 `json:"candidate"`
}

// Invocation names the Ward grant and the numeric GitHub repository ID of
// a call, and, for a grant that needs approval, the approval ticket ID.
type Invocation struct {
	Grant      string `json:"grant_id"`
	Repository string `json:"repository_id"`
	Approval   string `json:"approval,omitempty"`
}

// Issue is an issue that an invocation listed. Pull requests are left out.
type Issue struct {
	Number int64  `json:"number"`
	Title  string `json:"title"`
	State  string `json:"state"`
}

// Operation is an invocation: its state (pending, success, failed or
// unknown), the credential version it used and the issues it listed.
type Operation struct {
	ID      string  `json:"id"`
	State   string  `json:"state"`
	Version int64   `json:"version"`
	Issues  []Issue `json:"issues,omitempty"`
}

// The errors a call returns, mapped from Coffer's HTTP status. A call
// that cannot reach Coffer, or whose response cannot be read, returns
// ErrUnavailable wrapping the cause, such as context.Canceled.
var (
	ErrDenied      = errors.New("coffer: permission denied")
	ErrApproval    = errors.New("coffer: approval required")
	ErrConflict    = errors.New("coffer: conflict")
	ErrInvalid     = errors.New("coffer: invalid request")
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

func (c *Client) call(ctx context.Context, token, path, id, key string, in, out any) error {
	if id != "" {
		uid, err := uuid.Parse(id)
		if err != nil || uid.String() != id {
			return ErrInvalid
		}
	}
	path = strings.ReplaceAll(path, "{id}", id)
	method := "GET"
	var body bytes.Buffer
	if in != nil {
		method = "POST"
		if json.NewEncoder(&body).Encode(in) != nil {
			return ErrInvalid
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/v1/"+path, &body)
	if err != nil {
		return ErrInvalid
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
		if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(out); err != nil {
			return fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil
	case 400:
		return ErrInvalid
	case 409:
		return ErrConflict
	case 401, 403, 404:
		return ErrDenied
	case 428:
		return ErrApproval
	default:
		return ErrUnavailable
	}
}

// Register stores secret as a new credential with an administrator's
// token. Repeating key with the same secret returns the same credential.
func (c *Client) Register(ctx context.Context, token, key, secret string) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials", "", key, Registration{secret}, &m)
	return
}

// Describe returns the credential's metadata.
func (c *Client) Describe(ctx context.Context, token, id string) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials/{id}", id, "", nil, &m)
	return
}

// Rotate stages a new version. Each call stages one: repeating it after a
// lost response stages another, and Activate picks the one to use.
func (c *Client) Rotate(ctx context.Context, token, id string, input Rotation) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials/{id}/versions", id, "", input, &m)
	return
}

// Activate makes a staged version the active one. It fails with
// ErrConflict once the expected version is no longer active.
func (c *Client) Activate(ctx context.Context, token, id string, input Activation) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials/{id}/activate", id, "", input, &m)
	return
}

// Disable stops all use of the credential.
func (c *Client) Disable(ctx context.Context, token, id string) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials/{id}/disable", id, "", struct{}{}, &m)
	return
}

// Invoke makes the granted call with the agent's token. Repeating key
// returns the stored operation and never calls GitHub again.
func (c *Client) Invoke(ctx context.Context, token, id, key string, input Invocation) (o Operation, err error) {
	err = c.call(ctx, token, "credentials/{id}/invoke", id, key, input, &o)
	return
}

// Operation returns an invocation's state, without its issues.
func (c *Client) Operation(ctx context.Context, token, id string) (o Operation, err error) {
	err = c.call(ctx, token, "operations/{id}", id, "", nil, &o)
	return
}

// Audit returns the most recent audit records of the credential.
func (c *Client) Audit(ctx context.Context, token, id string) (p wake.Page, err error) {
	err = c.call(ctx, token, "credentials/{id}/audit", id, "", nil, &p)
	return
}

// Approval is a ticket that lets the agent make one invocation.
type Approval struct {
	ID string `json:"id"`
}

// Approve issues the grantor's ticket for the invocation with request key
// key. Repeating it returns the same ticket while that is unused and
// unexpired, and a new one once it has expired or the grant has changed;
// it fails with ErrConflict once the ticket has been used.
func (c *Client) Approve(ctx context.Context, token, id, key string, input Invocation) (a Approval, err error) {
	err = c.call(ctx, token, "credentials/{id}/approve", id, key, input, &a)
	return
}

// Recover looks up a consumed approval by its original request key. It never dispatches.
func (c *Client) Recover(ctx context.Context, token, id, key string, input Invocation) (o Operation, err error) {
	err = c.call(ctx, token, "credentials/{id}/recover", id, key, input, &o)
	return
}

// Unresolved is an invocation whose outcome is unknown and not yet
// reviewed.
type Unresolved struct {
	ID       string    `json:"id"`
	Request  string    `json:"request_id"`
	Upstream string    `json:"upstream_id,omitempty"`
	Started  time.Time `json:"started_at"`
}

// Review records an administrator's finding on an unresolved operation.
type Review struct {
	Operation string `json:"operation_id"`
	Finding   string `json:"finding"`
	Evidence  string `json:"evidence_ref"`
}

// Unresolved lists the credential's unresolved invocations.
func (c *Client) Unresolved(ctx context.Context, token, id string) (out []Unresolved, err error) {
	err = c.call(ctx, token, "credentials/{id}/unresolved", id, "", nil, &out)
	return
}

// Resolve records a review of an unresolved invocation.
func (c *Client) Resolve(ctx context.Context, token, id string, in Review) error {
	return c.call(ctx, token, "credentials/{id}/resolve", id, "", in, &struct{}{})
}
