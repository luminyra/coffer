// Command coffer serves the Ward-backed credential API.
//
//	coffer [-config coffer.toml]        serve
//	coffer upgrade-v0.3.0 [-yes] [-config coffer.toml]  rehearse or apply the v0.3.0 upgrade offline
//	coffer rekey [-config coffer.toml]  seal every secret and result under the first key
//	coffer verify-audit [-config coffer.toml]  check the audit's hash chains
//	coffer principal delete APP [ID...] [-yes] [-config coffer.toml]
//	                                    list the users and machines whom Ward deleted
//	                                    without coffer hearing of it, and with -yes
//	                                    remove what is kept for them, for good
//	coffer check [-config coffer.toml]  validate the configuration and exit
//	coffer version                      print the version
//
// Settings come from flags, COFFER_ variables and the TOML file that
// -config or COFFER_CONFIG names; coffer -h lists them.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/luminyra/coffer/internal/app"
	"github.com/luminyra/srv"
)

func main() {
	srv.Main(func(ctx context.Context) error { return run(ctx, os.Args[1:], os.Stdout, nil) })
}

func run(ctx context.Context, args []string, stdout io.Writer, lookup func(string) (string, bool)) error {
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	o := app.Options{Version: srv.Version(), Lookup: lookup}
	switch command {
	case "upgrade-v0.3.0":
		return app.UpgradeV030(ctx, args[1:], o, stdout)
	case "rekey":
		count, err := app.Rekey(ctx, args[1:], o)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "rekeyed %d values\n", count)
		return err
	case "verify-audit":
		count, err := app.VerifyAudit(ctx, args[1:], o)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "verified %d events\n", count)
		return err
	case "principal":
		if len(args) < 2 || args[1] != "delete" {
			return srv.UsageError(errors.New("usage: coffer principal delete APP [ID...] [-yes] [flags]"))
		}
		return app.DeletePrincipals(ctx, args[2:], o, stdout)
	case "check":
		return app.Check(ctx, args[1:], o, stdout)
	case "version":
		_, err := fmt.Fprintln(stdout, srv.Version())
		return err
	}
	return app.Run(ctx, args, o)
}
