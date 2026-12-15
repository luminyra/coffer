// Command coffer serves the Ward-backed credential API.
//
//	coffer [-config coffer.yaml]        serve
//	coffer rekey [-config coffer.yaml]  seal every version under the first key
//	coffer check [-config coffer.yaml]  validate the configuration and exit
//	coffer version                      print the version
//
// Settings come from flags, COFFER_ variables and the YAML file that
// -config or COFFER_CONFIG names; coffer -h lists them.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime/debug"

	_ "github.com/jackc/pgx/v5/stdlib"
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
	o := app.Options{Version: version(), Lookup: lookup}
	switch command {
	case "rekey":
		count, err := app.Rekey(ctx, args[1:], o)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "rekeyed %d versions\n", count)
		return err
	case "check":
		if _, err := app.Load(args[1:], lookup, stdout); err != nil {
			return err
		}
		_, err := fmt.Fprintln(stdout, "configuration ok")
		return err
	case "version":
		_, err := fmt.Fprintln(stdout, version())
		return err
	}
	return app.Run(ctx, args, o)
}

func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "devel"
}
