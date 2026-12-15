// Package aha bridges one explicitly bound AHA owner and agent to Ward and Coffer.
package aha

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/sdk"
	"github.com/luminyra/dock"
	"github.com/luminyra/tide"
	"github.com/luminyra/ward/authz"
)

type Binding struct{ Owner, Agent, Credential, Repository, Grant string }
type Config struct {
	Binding
	Key    string
	Tokens func() (owner, agent string, err error)
	Ward   *authz.Client
	Coffer *sdk.Client
}

type request struct{ Owner, Agent, Repository, Ticket, Request string }
type task struct {
	Binding
	Version   int64
	Operation string
}

type input struct {
	Ticket string `json:"ticket"`
}

func New(db *cask.DB, c Config) (http.Handler, error) {
	if len(c.Key) < 32 || c.Owner == "" || c.Agent == "" || c.Grant == "" || c.Credential == "" || c.Repository == "" || c.Ward == nil || c.Coffer == nil || c.Tokens == nil {
		return nil, errors.New("incomplete pilot config")
	}
	store, err := tide.NewSQLStore(db, tide.SQLConfig{Table: "aha_approval"})
	if err != nil {
		return nil, err
	}
	for _, q := range store.Schema() {
		if _, err = db.Pool().Exec(q); err != nil {
			return nil, err
		}
	}
	e, err := tide.New(store, tide.Config{})
	if err != nil {
		return nil, err
	}
	k, err := tide.Register(e, tide.Spec[task]{
		Kind: "issues", States: []tide.State{"pending", "running", "finished", "expired", "unknown"}, Initial: "pending", Final: []tide.State{"finished", "expired", "unknown"},
		Timeouts: map[tide.State]time.Duration{"pending": 24 * time.Hour, "running": time.Minute},
		Events: []tide.Event{
			{Name: "approve", From: []tide.State{"pending"}, To: "running"},
			{Name: "expire", From: []tide.State{"pending"}, To: "expired", On: tide.Deadline},
			{Name: "finish", From: []tide.State{"running"}, To: "finished"},
			{Name: "lost", From: []tide.State{"running"}, To: "unknown", On: tide.Deadline},
		}})
	if err != nil {
		return nil, err
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		var q request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if r.Method != "POST" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+c.Key)) != 1 ||
			dec.Decode(&q) != nil || dec.Decode(new(any)) != io.EOF || q.Owner != c.Owner || q.Agent != c.Agent || q.Repository != c.Repository {
			w.WriteHeader(403)
			return
		}
		if _, err := e.Sweep(ctx); err != nil {
			w.WriteHeader(503)
			return
		}
		owner, agent, err := c.Tokens()
		if err != nil {
			w.WriteHeader(503)
			return
		}
		d, err := c.Ward.Check(ctx, agent, authz.Check{Target: "coffer", Resource: c.Credential, Action: authz.Issues, Repository: q.Repository, GrantID: c.Grant})
		if errors.Is(err, authz.ErrUnavailable) {
			w.WriteHeader(503)
			return
		}
		if err != nil || d.Effect != authz.NeedsApproval {
			w.WriteHeader(403)
			return
		}
		a, err := c.Ward.Current(ctx, owner)
		if errors.Is(err, authz.ErrUnavailable) {
			w.WriteHeader(503)
			return
		}
		if err != nil || a.User != d.Grantor || a.App != d.Actor.App || a.Org != d.Actor.Org {
			w.WriteHeader(403)
			return
		}
		data := task{Binding: c.Binding, Version: d.Version}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/propose" && q.Ticket == "" {
			if q.Request == "" || len(q.Request) > 64 {
				w.WriteHeader(400)
				return
			}
			p, err := k.Start(ctx, tide.Start[task]{Key: c.Grant + "/" + q.Request, Subject: c.Owner, Data: data})
			if errors.Is(err, tide.ErrDuplicate) {
				if p.Data != data || p.State != "pending" {
					w.WriteHeader(409)
					return
				}
				err = nil
			}
			if err != nil {
				w.WriteHeader(503)
				return
			}
			json.NewEncoder(w).Encode(input{p.ID})
			return
		}
		if (r.URL.Path != "/approve" && r.URL.Path != "/recover") || q.Ticket == "" {
			w.WriteHeader(400)
			return
		}
		p, err := k.Get(ctx, q.Ticket)
		if err != nil || p.Key != c.Grant+"/"+q.Request || p.Data.Binding != c.Binding || p.Data.Version != d.Version {
			w.WriteHeader(409)
			return
		}
		// Lost response or interrupted bridge: lookup only. A running
		// process may still have an original execution in flight.
		switch p.State {
		case "running", "unknown", "finished":
			op, err := c.Coffer.Recover(ctx, agent, c.Credential, p.ID, sdk.Invocation{Grant: c.Grant, Repository: q.Repository})
			if errors.Is(err, sdk.ErrDenied) {
				w.WriteHeader(403)
				return
			}
			if err != nil {
				w.WriteHeader(503)
				return
			}
			if op.ID != "" && p.Data.Operation != "" && op.ID != p.Data.Operation {
				w.WriteHeader(409)
				return
			}
			if p.State == "running" && (op.State == "success" || op.State == "failed") {
				_, err = k.Fire(ctx, p.ID, "finish", tide.Change[task]{Version: p.Version, Update: func(v *task) error { v.Operation = op.ID; return nil }})
				if err != nil && !errors.Is(err, tide.ErrConflict) && !errors.Is(err, tide.ErrDuplicate) {
					w.WriteHeader(503)
					return
				}
			}
			json.NewEncoder(w).Encode(op)
			return
		case "pending":
			if r.URL.Path != "/approve" || !p.Deadline.After(time.Now()) {
				w.WriteHeader(409)
				return
			}
		default:
			w.WriteHeader(409)
			return
		}
		p, err = k.Fire(ctx, p.ID, "approve", tide.Change[task]{Version: p.Version})
		if err != nil {
			w.WriteHeader(409)
			return
		}
		op, err := c.execute(ctx, owner, agent, p.ID, d.Actor.User)
		if err != nil {
			w.WriteHeader(502)
			return
		}
		_, err = k.Fire(ctx, p.ID, "finish", tide.Change[task]{Version: p.Version, Update: func(v *task) error { v.Operation = op.ID; return nil }})
		if err != nil {
			w.WriteHeader(503)
			return
		}
		json.NewEncoder(w).Encode(op)
	}), nil
}

// Build a request-local executor so no Ward token enters the persisted call.
func (c Config) execute(ctx context.Context, owner, agent, key, subject string) (op sdk.Operation, err error) {
	principal := dock.Principal{Subject: subject, Kind: "agent"}
	srv, err := dock.NewServer(dock.Options{Identity: dock.Static(principal)})
	if err != nil {
		return op, err
	}
	err = srv.Add(dock.NewTool("coffer_issues", dock.Spec{Input: dock.Object(dock.Required("ticket", dock.String()))}, func(ctx context.Context, in input) (string, error) {
		v := sdk.Invocation{Grant: c.Grant, Repository: c.Repository}
		t, err := c.Coffer.Approve(ctx, owner, c.Credential, in.Ticket, v)
		if err != nil {
			return "", err
		}
		v.Approval = t.ID
		op, err = c.Coffer.Invoke(ctx, agent, c.Credential, in.Ticket, v)
		return op.ID, err
	}))
	if err != nil {
		return op, err
	}
	args, _ := json.Marshal(input{key})
	call, err := dock.NewCall("coffer_issues", args, principal)
	if err != nil {
		return op, err
	}
	result, err := srv.Execute(ctx, call)
	if err != nil || result.IsError || op.ID == "" {
		return op, errors.New("execution unavailable")
	}
	return op, nil
}
