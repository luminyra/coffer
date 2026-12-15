// Command aha-pilot connects the local Hub to a single Ward delegation.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/examples/aha"
	"github.com/luminyra/coffer/sdk"
	"github.com/luminyra/sl"
	"github.com/luminyra/srv"
	"github.com/luminyra/ward/authz"
)

func tokens() (string, string, error) {
	owner, err := os.ReadFile(os.Getenv("PILOT_OWNER_FILE"))
	if err != nil {
		return "", "", err
	}
	agent, err := os.ReadFile(os.Getenv("PILOT_AGENT_FILE"))
	return strings.TrimSpace(string(owner)), strings.TrimSpace(string(agent)), err
}

func main() {
	logger := sl.New(os.Stderr, sl.Config{})
	slog.SetDefault(logger)
	srv.Main(func(ctx context.Context) error { return run(ctx, logger) })
}

func run(ctx context.Context, logger *slog.Logger) error {
	ward, err := authz.NewClient(os.Getenv("COFFER_WARD_ORIGIN"))
	if err != nil {
		return srv.UsageError(err)
	}
	client, err := sdk.New(os.Getenv("PILOT_COFFER_ORIGIN"))
	if err != nil {
		return srv.UsageError(err)
	}
	db, err := cask.Open("pgx", cask.PoolConfig{URL: os.Getenv("PILOT_DATABASE_URL")}, cask.Config{Dialect: cask.Postgres})
	if err != nil {
		return errors.New("pilot database unavailable")
	}
	defer db.Close()
	h, err := aha.New(db, aha.Config{Ward: ward, Coffer: client, Tokens: tokens, Key: os.Getenv("AHA_COFFER_KEY"),
		Owner: os.Getenv("PILOT_OWNER"), Agent: os.Getenv("PILOT_AGENT"), Credential: os.Getenv("PILOT_CREDENTIAL"), Grant: os.Getenv("PILOT_GRANT"), Repository: os.Getenv("PILOT_REPOSITORY")})
	if err != nil {
		return srv.UsageError(errors.New("invalid pilot configuration or schema"))
	}
	lifecycle := srv.New(srv.Config{Logger: logger})
	lifecycle.Add(srv.Serve("pilot", srv.HTTP("127.0.0.1:9147", &http.Server{
		Handler: h, ReadTimeout: 5 * time.Second, WriteTimeout: 50 * time.Second,
		ErrorLog: slog.NewLogLogger(logger.Handler(), slog.LevelDebug),
	})))
	return lifecycle.Run(ctx)
}
