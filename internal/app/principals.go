package app

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/luminyra/coffer"
	coffersdk "github.com/luminyra/coffer/sdk/go"
	"github.com/luminyra/obs/telemetry"
	"github.com/luminyra/sl"
	"github.com/luminyra/srv"
	"github.com/luminyra/ward/sdk/go/leavers"
)

// DeletePrincipals finds the users and machines of an app whom Ward deleted
// without coffer hearing of it, and says on stdout what coffer keeps for
// each; with -yes it removes that. args are the command's: the app, IDs to
// look at instead of all, -yes, and then flags. It asks Ward with the app's
// key in ward.secret_keys, and acts on nobody whom Ward does not say to be
// gone.
func DeletePrincipals(ctx context.Context, args []string, o Options, stdout io.Writer) error {
	app, ids, yes, flags, err := leavers.Args(args)
	if err != nil {
		return srv.UsageError(errors.New("usage: coffer principal delete APP [ID...] [-yes] [flags]"))
	}
	out := output(o)
	cfg, err := Load(flags, o.Lookup, out)
	if err != nil {
		return err
	}
	key := cfg.Ward.SecretKeys[app]
	if key == "" {
		return srv.UsageError(fmt.Errorf("asking Ward takes ward.secret_keys of %q", app))
	}
	logger := sl.New(out, cfg.Log)
	slog.SetDefault(logger)
	db, err := open(cfg, nil)
	if err != nil {
		return err
	}
	defer db.Close()
	s, err := newServer(ctx, cfg, db, nobody{}, nil)
	if err != nil {
		return err
	}
	known, err := s.Principals(ctx, app)
	if errors.Is(err, coffersdk.ErrInvalid) {
		return srv.UsageError(fmt.Errorf("app %q is none that Coffer keeps anything of", app))
	}
	if err != nil {
		return err
	}
	ins, err := telemetry.Setup(ctx, telemetry.Config{}, telemetry.WithService("coffer", o.Version))
	if err != nil {
		return err
	}
	defer func() { _ = ins.Shutdown(context.WithoutCancel(ctx)) }()
	m, err := join(cfg, logger)
	if err != nil {
		return err
	}
	client, err := wardClient(cfg, m, ins)
	if err != nil {
		return err
	}
	defer client.Close()
	err = leavers.Sweep{
		Ward: client.Origin, App: app, Key: key, Client: client.Client, IDs: ids, Yes: yes, Out: stdout,
		Known: func(context.Context) ([]string, error) { return known, nil },
		Describe: func(ctx context.Context, id string) (string, error) {
			if !slices.Contains(known, id) {
				return "", leavers.ErrUnknown
			}
			h, err := s.Holdings(ctx, app, id)
			return describe(h), err
		},
		Delete: func(ctx context.Context, id string) (string, error) {
			changes, err := s.DeletePrincipal(ctx, app, id, time.Now())
			return fmt.Sprintf("it, with %d entries in the audit", changes), err
		},
	}.Run(ctx)
	if errors.Is(err, leavers.ErrUsage) {
		return srv.UsageError(err)
	}
	return err
}

// describe says what h is, without what there is none of.
func describe(h coffer.Holdings) string {
	var parts []string
	for _, p := range []struct {
		n    int
		what string
	}{
		{h.Credentials, "credentials"}, {h.Secrets, "secrets"}, {h.Held, "grants to them"}, {h.Given, "grants to others"},
		{h.Waiting, "requests that wait"}, {h.Results, "results"},
	} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d", p.what, p.n))
		}
	}
	return cmp.Or(strings.Join(parts, "; "), "nothing, only the record of what ran is left")
}
