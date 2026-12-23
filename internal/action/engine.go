package action

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/luminyra/trans/client"
)

// The limits of one call.
const (
	callTimeout = 10 * time.Second
	maxResponse = 4 << 20
	maxResult   = 256 << 10
)

// State is how a call ended.
type State string

// The states of a finished call. Unknown means that a write may have taken
// effect: it must not be sent again before somebody has looked.
const (
	Success State = "success"
	Failed  State = "failed"
	Unknown State = "unknown"
)

// The reasons of a call that did not end with a result. They are the whole
// of what a caller learns: the provider's own words may repeat anything.
const (
	ReasonRejected     = "credential_rejected"
	ReasonForbidden    = "forbidden"
	ReasonNotFound     = "not_found"
	ReasonInvalid      = "refused_by_provider"
	ReasonRateLimited  = "rate_limited"
	ReasonRedirected   = "redirected"
	ReasonProvider     = "provider_error"
	ReasonUnreachable  = "unreachable"
	ReasonInterrupted  = "interrupted"
	ReasonUnreadable   = "unreadable_response"
	ReasonTooLarge     = "response_too_large"
	ReasonSecretEchoed = "credential_in_response"
)

// Outcome is what came of a call.
type Outcome struct {
	State State
	// Reason says why there is no result.
	Reason string
	// Result is the filtered response as JSON; nil without one.
	Result []byte
	// Status is the provider's HTTP status, 0 without a response, and
	// UpstreamID its ID of the request.
	Status     int
	UpstreamID string
	// Wait is how long the provider wants to be left alone, zero unless
	// the reason is rate_limited.
	Wait time.Duration
}

// Engine performs the actions of a catalog.
type Engine struct {
	*Catalog
	http *http.Client
}

// NewTransport returns the settings of the connections to providers, without
// the guard that NewEngine adds.
func NewTransport() *http.Transport {
	return &http.Transport{
		TLSHandshakeTimeout: callTimeout, MaxResponseHeaderBytes: 64 << 10, ForceAttemptHTTP2: true,
		// Keep this, although it costs a handshake per request. When an idle
		// HTTP/1.1 connection receives more than the response announced,
		// net/http writes the start of it to the standard log, whatever this
		// package does with errors. A provider or a proxy that repeats the
		// request there would put the credential in the log.
		DisableKeepAlives: true,
	}
}

// NewEngine returns the engine of c. Its client connects only to public
// addresses, checked when it connects, and only to port 443; it follows no
// redirect, which could carry the credential elsewhere, and uses no proxy
// from the environment. transport, when not nil, replaces all of that, for
// tests.
func NewEngine(c *Catalog, transport http.RoundTripper) (*Engine, error) {
	guard, err := client.NewGuard(client.GuardConfig{Ports: []uint16{443}, MaxRedirects: -1})
	if err != nil {
		return nil, err
	}
	hc := guard.Client(NewTransport())
	if transport != nil {
		hc.Transport = transport
	}
	hc.Timeout = callTimeout
	return &Engine{Catalog: c, http: hc}, nil
}

// Do performs a with params, which Bind returned, and secret. It sends the
// request at most once.
func (e *Engine) Do(ctx context.Context, a *Action, params Params, secret string) Outcome {
	path, query, body := a.request(params)
	r := e.send(ctx, a.Provider, a.Method, path, query, body, secret)
	out := Outcome{Status: r.status, UpstreamID: r.id, Wait: r.wait()}
	switch {
	case r.err != nil && !r.sent:
		out.State, out.Reason = Failed, ReasonUnreachable
	case r.err != nil && r.status == 0:
		out.State, out.Reason = Unknown, ReasonInterrupted
	case r.status >= 500, r.status == http.StatusRequestTimeout:
		// A proxy on the way may answer 408 for a request that the provider
		// went on to perform.
		out.State, out.Reason = Unknown, ReasonProvider
	case r.status < 200 || r.status > 299:
		out.State, out.Reason = Failed, refusal(r)
	default:
		// The provider did it. What is wrong with the answer from here on
		// says nothing against that.
		out.State = Success
		out.Result, out.Reason = a.result(r, secret)
	}
	if a.Effect == Read && out.Reason != "" {
		// Reading changes nothing, so there is nothing to look into.
		out.State = Failed
	}
	if out.Reason != "" {
		// An error of net/http quotes what it could not parse, which may
		// repeat the credential, and the URL with its parameters. Only its
		// kind is logged.
		slog.WarnContext(ctx, "provider call without a result", slog.String("action", a.name), slog.String("state", string(out.State)),
			slog.String("reason", out.Reason), slog.Int("status", r.status), slog.String("upstream_id", r.id), slog.String("cause", r.cause()))
	}
	return out
}

// cause names the kind of error that r ended with, in a word of coffer's
// own; it is empty without an error.
func (r response) cause() string {
	var timeout net.Error
	var name *net.DNSError
	var op *net.OpError
	var certificate *tls.CertificateVerificationError
	switch {
	case r.err == nil:
		return ""
	case errors.Is(r.err, errTooLarge):
		return "too_large"
	case errors.Is(r.err, context.Canceled):
		return "canceled"
	case errors.Is(r.err, context.DeadlineExceeded), errors.As(r.err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.Is(r.err, client.ErrBlocked):
		return "address_refused"
	case errors.As(r.err, &name):
		return "name_not_resolved"
	case errors.As(r.err, &certificate):
		return "certificate_refused"
	case !r.sent:
		return "not_connected"
	case errors.Is(r.err, io.EOF), errors.Is(r.err, io.ErrUnexpectedEOF), errors.As(r.err, &op):
		return "connection_lost"
	}
	return "malformed_response"
}

// refusal says what a response that is not a success means.
func refusal(r response) string {
	switch {
	case r.status == http.StatusUnauthorized:
		return ReasonRejected
	case r.status == http.StatusTooManyRequests,
		r.status == http.StatusForbidden && (r.header.Get("Retry-After") != "" || r.header.Get("X-RateLimit-Remaining") == "0"):
		return ReasonRateLimited
	case r.status == http.StatusForbidden:
		return ReasonForbidden
	case r.status == http.StatusNotFound, r.status == http.StatusGone:
		return ReasonNotFound
	case r.status < 400:
		return ReasonRedirected
	case r.status == http.StatusRequestTimeout:
		return ReasonProvider
	}
	return ReasonInvalid
}

// wait returns how long a provider that limits the credential wants to be
// left alone: what it says, within an hour, or a minute.
func (r response) wait() time.Duration {
	if r.status < 400 || refusal(r) != ReasonRateLimited {
		return 0
	}
	wait := time.Minute
	if n, err := strconv.ParseInt(r.header.Get("Retry-After"), 10, 32); err == nil {
		wait = time.Duration(n) * time.Second
	} else if n, err := strconv.ParseInt(r.header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
		wait = time.Until(time.Unix(n, 0))
	}
	return min(max(wait, time.Second), time.Hour)
}

// result filters the body of a successful response.
func (a *Action) result(r response, secret string) ([]byte, string) {
	if r.err != nil {
		if errors.Is(r.err, errTooLarge) {
			return nil, ReasonTooLarge
		}
		return nil, ReasonUnreadable
	}
	v, err := decode(r.body)
	if err != nil {
		return nil, ReasonUnreadable
	}
	var out any
	if a.List {
		if a.Items != "" {
			v = lookup(v, a.Items)
		}
		rows, ok := v.([]any)
		if !ok {
			return nil, ReasonUnreadable
		}
		items := []any{}
		for _, row := range rows {
			if _, object := row.(map[string]any); !object {
				return nil, ReasonUnreadable
			}
			if a.Skip != "" && lookup(row, a.Skip) != nil {
				continue
			}
			kept, _ := a.fields.project(row)
			items = append(items, kept)
		}
		list := map[string]any{"items": items}
		if next := r.nextPage(); a.Paged && next > 0 {
			list["next_page"] = next
		}
		out = list
	} else {
		if _, object := v.(map[string]any); !object {
			return nil, ReasonUnreadable
		}
		out, _ = a.fields.project(v)
	}
	if newScanner(secret).found(out) {
		return nil, ReasonSecretEchoed
	}
	b, err := json.Marshal(out)
	switch {
	case err != nil:
		return nil, ReasonUnreadable
	case len(b) > maxResult:
		return nil, ReasonTooLarge
	}
	return b, ""
}

func decode(body []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	// IDs may exceed what a float64 holds.
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("more than one value")
	}
	return v, nil
}

type response struct {
	status int
	header http.Header
	body   []byte
	id     string
	page   int
	// err is what went wrong; sent says that part of the request may have
	// reached the provider.
	err  error
	sent bool
}

var errTooLarge = errors.New("response too large")

// nextPage returns the number of the page after this one, 0 on the last.
// Only the provider's word that there is one is used, not its link.
func (r response) nextPage() int {
	for _, link := range r.header.Values("Link") {
		if strings.Contains(link, `rel="next"`) {
			return r.page + 1
		}
	}
	return 0
}

// send makes one request to the provider's origin.
func (e *Engine) send(ctx context.Context, provider, method, path, query string, body []byte, secret string) (r response) {
	p := e.Providers[provider]
	target := p.Origin + path
	if query != "" {
		target += "?" + query
	}
	r.page = 1
	if q, err := url.ParseQuery(query); err == nil && q.Has("page") {
		r.page, _ = strconv.Atoi(q.Get("page"))
	}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { r.sent = true }})
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		r.err = err
		return r
	}
	if req.URL.Scheme != p.origin.Scheme || req.URL.Host != p.origin.Host || req.URL.User != nil || req.URL.EscapedPath() != path {
		r.err = fmt.Errorf("the request would leave %s", p.Origin)
		return r
	}
	if body == nil {
		req.Body, req.GetBody, req.ContentLength = http.NoBody, nil, 0
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	for name, value := range p.Headers {
		req.Header.Set(name, value)
	}
	req.Header.Set("User-Agent", "coffer")
	req.Header.Set("Authorization", "Bearer "+secret)
	res, err := e.http.Do(req)
	if err != nil {
		r.err = err
		return r
	}
	defer res.Body.Close()
	r.sent, r.status, r.header = true, res.StatusCode, res.Header
	if id := res.Header.Get(p.RequestID); len(id) <= 128 && !newScanner(secret).text(id) {
		r.id = id
	}
	r.body, r.err = io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if r.err == nil && len(r.body) > maxResponse {
		r.err = errTooLarge
	}
	return r
}

// Check asks the provider whether it accepts secret, and returns the reason
// if it does not.
func (e *Engine) Check(ctx context.Context, provider, secret string) string {
	r := e.send(ctx, provider, http.MethodGet, e.Providers[provider].Check, "", nil, secret)
	switch {
	case r.status == 0:
		return ReasonUnreachable
	case r.status >= 500:
		return ReasonProvider
	case r.status != http.StatusOK:
		return refusal(r)
	}
	return ""
}

// Resolvable reports whether value is a name that Resolve can look up for
// the parameter.
func (a *Action) Resolvable(param, value string) bool {
	p := a.Params[param]
	if p.resolvable == nil || !p.resolvable.MatchString(value) {
		return false
	}
	return literalPath("/"+value) == nil
}

// Resolve returns the ID behind a resolvable name, such as a repository's,
// and the provider's own spelling of the name. Without one it returns the
// reason.
func (e *Engine) Resolve(ctx context.Context, a *Action, param, value, secret string) (id, label, reason string) {
	p := a.Params[param]
	r := e.send(ctx, a.Provider, http.MethodGet, strings.TrimSuffix(p.Resolve, "{value}")+value, "", nil, secret)
	switch {
	case r.status == 0:
		return "", "", ReasonUnreachable
	case r.status >= 500:
		return "", "", ReasonProvider
	case r.status != http.StatusOK:
		return "", "", refusal(r)
	}
	v, err := decode(r.body)
	if r.err != nil || err != nil {
		return "", "", ReasonUnreadable
	}
	n, _ := lookup(v, p.ResolveID).(json.Number)
	label, _ = lookup(v, p.ResolveLabel).(string)
	if !ValidID(n.String()) || !p.resolvable.MatchString(label) || newScanner(secret).text(label) {
		return "", "", ReasonUnreadable
	}
	return n.String(), label, ""
}
