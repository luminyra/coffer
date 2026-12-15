// Command coffer serves the Ward-backed credential API on loopback.
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/luminyra/cask"
	"github.com/luminyra/coffer"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/ward/authz"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	ward, err := authz.NewClient(os.Getenv("COFFER_WARD_ORIGIN"))
	if err != nil {
		return err
	}
	keys, err := safe.ParseKeyring(os.Getenv("COFFER_KEYS"))
	if err != nil {
		return err
	}
	digest, err := safe.ParseKey(os.Getenv("COFFER_DIGEST_KEY"))
	if err != nil {
		return err
	}
	dsn := os.Getenv("COFFER_DATABASE_URL")
	if dsn == "" {
		return errors.New("COFFER_DATABASE_URL is required")
	}
	db, err := cask.Open("pgx", cask.PoolConfig{URL: dsn}, cask.Config{Dialect: cask.Postgres})
	if err != nil {
		return errors.New("cannot open Coffer database")
	}
	defer db.Close()
	service, err := coffer.New(ctx, db, ward, keys, digest)
	if err != nil {
		return errors.New("cannot initialize Coffer schema or keys")
	}
	if len(os.Args) > 1 {
		if len(os.Args) != 2 || os.Args[1] != "rekey" {
			return errors.New("usage: coffer [rekey]")
		}
		count, err := service.Rekey(ctx)
		if err != nil {
			return errors.New("rekey interrupted; retain all keys and retry")
		}
		log.Printf("rekeyed %d versions", count)
		return nil
	}
	addr := os.Getenv("COFFER_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8174"
	}
	server := http.Server{Addr: addr, Handler: service.Handler(), ReadTimeout: 10 * time.Second, WriteTimeout: 40 * time.Second, IdleTimeout: time.Minute}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServe() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		finish, cancel := context.WithTimeout(context.Background(), 40*time.Second)
		defer cancel()
		return server.Shutdown(finish)
	}
}
