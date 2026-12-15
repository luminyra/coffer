// Command aha-pilot connects the local Hub to a single Ward delegation.
package main

import (
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/luminyra/cask"
	"github.com/luminyra/coffer/examples/aha"
	"github.com/luminyra/coffer/sdk"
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
	ward, err := authz.NewClient(os.Getenv("COFFER_WARD_ORIGIN"))
	if err != nil {
		log.Fatal(err)
	}
	client, err := sdk.New(os.Getenv("PILOT_COFFER_ORIGIN"))
	if err != nil {
		log.Fatal(err)
	}
	db, err := cask.Open("pgx", cask.PoolConfig{URL: os.Getenv("PILOT_DATABASE_URL")}, cask.Config{Dialect: cask.Postgres})
	if err != nil {
		log.Fatal("pilot database unavailable")
	}
	defer db.Close()
	h, err := aha.New(db, aha.Config{Ward: ward, Coffer: client, Tokens: tokens, Key: os.Getenv("AHA_COFFER_KEY"),
		Owner: os.Getenv("PILOT_OWNER"), Agent: os.Getenv("PILOT_AGENT"), Credential: os.Getenv("PILOT_CREDENTIAL"), Grant: os.Getenv("PILOT_GRANT"), Repository: os.Getenv("PILOT_REPOSITORY")})
	if err != nil {
		log.Fatal("invalid pilot configuration or schema")
	}
	srv := http.Server{Addr: "127.0.0.1:9147", Handler: h, ReadTimeout: 5 * time.Second, WriteTimeout: 50 * time.Second}
	log.Fatal(srv.ListenAndServe())
}
