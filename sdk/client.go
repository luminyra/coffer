package coffer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/luminyra/wake"
)

type Metadata struct {
	ID        string `json:"id"`
	Active    bool   `json:"active"`
	Version   int64  `json:"version"`
	Candidate int64  `json:"candidate,omitempty"`
}

type Registration struct {
	Secret string `json:"secret"`
}

type Rotation struct {
	Expected int64  `json:"expected_version"`
	Secret   string `json:"secret"`
}

type Activation struct {
	Expected  int64 `json:"expected_version"`
	Candidate int64 `json:"candidate"`
}

type Invocation struct {
	Grant      string `json:"grant_id"`
	Repository string `json:"repository_id"`
	Approval   string `json:"approval,omitempty"`
}

type Issue struct {
	Number int64  `json:"number"`
	Title  string `json:"title"`
	State  string `json:"state"`
}

type Operation struct {
	ID      string  `json:"id"`
	State   string  `json:"state"`
	Version int64   `json:"version"`
	Issues  []Issue `json:"issues,omitempty"`
}

var (
	ErrDenied      = errors.New("coffer: permission denied")
	ErrApproval    = errors.New("coffer: approval required")
	ErrConflict    = errors.New("coffer: conflict")
	ErrInvalid     = errors.New("coffer: invalid request")
	ErrUnavailable = errors.New("coffer: service unavailable")
)

type Client struct {
	base string
	http *http.Client
}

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
// identity's mutual TLS. Redirects are never followed.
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
		return ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
		if json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(out) != nil {
			return ErrUnavailable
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

func (c *Client) Register(ctx context.Context, token, key, secret string) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials", "", key, Registration{secret}, &m)
	return
}

func (c *Client) Describe(ctx context.Context, token, id string) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials/{id}", id, "", nil, &m)
	return
}

func (c *Client) Rotate(ctx context.Context, token, id string, input Rotation) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials/{id}/versions", id, "", input, &m)
	return
}

func (c *Client) Activate(ctx context.Context, token, id string, input Activation) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials/{id}/activate", id, "", input, &m)
	return
}

func (c *Client) Disable(ctx context.Context, token, id string) (m Metadata, err error) {
	err = c.call(ctx, token, "credentials/{id}/disable", id, "", struct{}{}, &m)
	return
}

func (c *Client) Invoke(ctx context.Context, token, id, key string, input Invocation) (o Operation, err error) {
	err = c.call(ctx, token, "credentials/{id}/invoke", id, key, input, &o)
	return
}

func (c *Client) Operation(ctx context.Context, token, id string) (o Operation, err error) {
	err = c.call(ctx, token, "operations/{id}", id, "", nil, &o)
	return
}

func (c *Client) Audit(ctx context.Context, token, id string) (p wake.Page, err error) {
	err = c.call(ctx, token, "credentials/{id}/audit", id, "", nil, &p)
	return
}

type Approval struct {
	ID string `json:"id"`
}

func (c *Client) Approve(ctx context.Context, token, id, key string, input Invocation) (a Approval, err error) {
	err = c.call(ctx, token, "credentials/{id}/approve", id, key, input, &a)
	return
}

// Recover looks up a consumed approval by its original request key. It never dispatches.
func (c *Client) Recover(ctx context.Context, token, id, key string, input Invocation) (o Operation, err error) {
	err = c.call(ctx, token, "credentials/{id}/recover", id, key, input, &o)
	return
}

type Unresolved struct {
	ID       string    `json:"id"`
	Request  string    `json:"request_id"`
	Upstream string    `json:"upstream_id,omitempty"`
	Started  time.Time `json:"started_at"`
}
type Review struct {
	Operation string `json:"operation_id"`
	Finding   string `json:"finding"`
	Evidence  string `json:"evidence_ref"`
}

func (c *Client) Unresolved(ctx context.Context, token, id string) (out []Unresolved, err error) {
	err = c.call(ctx, token, "credentials/{id}/unresolved", id, "", nil, &out)
	return
}
func (c *Client) Resolve(ctx context.Context, token, id string, in Review) error {
	return c.call(ctx, token, "credentials/{id}/resolve", id, "", in, &struct{}{})
}
