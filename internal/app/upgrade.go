package app

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/luminyra/coffer"
	"github.com/luminyra/seal/safe"
)

// UpgradeV030 is an offline command. Only an explicit first -yes commits.
func UpgradeV030(ctx context.Context, args []string, o Options, stdout io.Writer) (err error) {
	apply := len(args) > 0 && args[0] == "-yes"
	if apply {
		args = args[1:]
	}
	cfg, err := Load(args, o.Lookup, output(o))
	if err != nil {
		return err
	}
	db, err := open(cfg, nil)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			err = errors.Join(err, redact("closing the database", closeErr, cfg.Database))
		}
	}()
	keys, err := safe.ParseKeyring(cfg.Keys)
	if err != nil {
		return errors.New("invalid keyring")
	}
	digest, err := safe.ParseKey(cfg.DigestKey)
	if err != nil {
		return errors.New("invalid digest key")
	}
	report, err := coffer.UpgradeV030(ctx, coffer.Options{
		DB: db, Keys: keys, DigestKey: digest, Retention: coffer.Retention(cfg.Retention),
	}, apply)
	if err != nil {
		return redact("v0.3.0 upgrade failed", err, cfg.Database)
	}
	mode := "preview (rolled back)"
	if apply {
		mode = "committed"
	}
	_, err = fmt.Fprintf(stdout, "%s: %d credentials, %d versions, %d newly disabled, %d invocations, %d pending marked unknown, %d retained results, %d archived approvals, %d archived audit events, no grants issued\n",
		mode, report.Credentials, report.Versions, report.Disabled, report.Invocations, report.Pending, report.Results, report.Approvals, report.Events)
	return err
}
