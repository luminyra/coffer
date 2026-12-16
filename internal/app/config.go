// Package app assembles and runs the coffer process: its configuration, the
// database, the Ward client, telemetry and the servers that srv runs.
package app

import (
	"errors"
	"flag"
	"io"
	"os"

	"github.com/luminyra/cask"
	"github.com/luminyra/codec/toml"
	"github.com/luminyra/conf"
	"github.com/luminyra/disc"
	"github.com/luminyra/disc/consul"
	"github.com/luminyra/obs/telemetry"
	"github.com/luminyra/seal/safe"
	"github.com/luminyra/seal/workload"
	"github.com/luminyra/sl"
	"github.com/luminyra/srv"
	"github.com/luminyra/veto"
	"github.com/luminyra/ward/authz"
)

// Config is coffer's configuration. Each setting comes, in this order of
// precedence, from a flag, a COFFER_ variable, the TOML file that -config
// or COFFER_CONFIG names, or its default.
type Config struct {
	// Addr is the address of the credential API. Keep it on loopback or
	// behind TLS.
	Addr string `toml:"addr" env:"ADDR" default:"127.0.0.1:8174" usage:"address of the credential API"`
	// WardOrigin is Ward's origin: HTTPS, or HTTP on loopback; or
	// disc:///ward-http, Ward's HTTP instances as discovery reports them.
	WardOrigin string `toml:"ward_origin" env:"WARD_ORIGIN" required:"true" usage:"Ward origin, HTTPS or loopback HTTP, or disc:///ward-http"`
	// Keys is the Seal Safe keyring that encrypts credentials: base64 keys
	// of 32 bytes, each optionally after an ID and a colon, separated by
	// spaces. The first one seals.
	Keys string `toml:"keys" env:"KEYS" required:"true" secret:"true" usage:"Seal Safe keyring, space-separated id:base64 keys"`
	// DigestKey is the stable base64 key of 32 bytes for registration
	// fingerprints, separate from Keys.
	DigestKey string          `toml:"digest_key" env:"DIGEST_KEY" required:"true" secret:"true" usage:"base64 32-byte key for registration fingerprints"`
	Database  cask.PoolConfig `toml:"database" env:"DATABASE"`
	Internal  Internal        `toml:"internal" env:"INTERNAL"`
	// AccessLog logs each request to the credential API.
	AccessLog bool             `toml:"access_log" env:"ACCESS_LOG" usage:"log each API request"`
	Log       sl.Config        `toml:"log" env:"LOG"`
	Telemetry telemetry.Config `toml:"telemetry" env:"TELEMETRY"`
	Lifecycle srv.Config       `toml:"lifecycle" env:"LIFECYCLE"`
	// Discovery registers the credential API in Consul while coffer is
	// ready, as coffer, and resolves a disc:/// ward_origin.
	Discovery consul.ServiceConfig `toml:"discovery" env:"DISCOVERY"`
	// Identity is coffer's identity among the platform's services: the API
	// serves mutual TLS with it, and coffer calls Ward with it.
	Identity workload.Config `toml:"identity" env:"IDENTITY"`
}

// Internal serves /livez, /readyz and /metrics, which clients must not
// reach.
type Internal struct {
	Addr     string `toml:"addr" env:"ADDR" default:"127.0.0.1:8175" usage:"address of /livez, /readyz and /metrics"`
	Disabled bool   `toml:"disabled" env:"DISABLED" usage:"serve no internal listener"`
}

// Validate checks the keys and Ward's origin that are set, without
// reporting their values; the required tags report the missing ones.
func (c Config) Validate() error {
	return veto.All(
		veto.Field("ward_origin", c.WardOrigin, func(s string) error {
			if _, ok := disc.Target(s); ok {
				if !c.Discovery.Enabled {
					return veto.Fail("DISCOVERY", "disc:/// needs discovery.enabled")
				}
				return nil
			}
			if _, err := authz.NewClient(s); s != "" && err != nil {
				return veto.Fail("ORIGIN", "must be an HTTPS origin, HTTP on loopback, or disc:///<service>")
			}
			return nil
		}),
		veto.Field("keys", c.Keys, func(s string) error {
			if _, err := safe.ParseKeyring(s); s != "" && err != nil {
				return veto.Fail("KEYRING", "must be space-separated base64 keys of 32 bytes, each optionally after an ID and a colon")
			}
			return nil
		}),
		veto.Field("digest_key", c.DigestKey, func(s string) error {
			if _, err := safe.ParseKey(s); s != "" && err != nil {
				return veto.Fail("KEY", "must be a base64 key of 32 bytes")
			}
			return nil
		}),
	)
}

// Program returns how coffer loads its configuration.
func Program(lookup func(string) (string, bool), out io.Writer) conf.Program {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	return conf.Program{Name: "coffer", Decode: toml.Unmarshal, Keys: "toml", Env: true, Lookup: lookup, Output: out}
}

// Load reads and validates the configuration. A problem with it is a usage
// error; -h returns an error that wraps flag.ErrHelp.
func Load(args []string, lookup func(string) (string, bool), out io.Writer) (Config, error) {
	program := Program(lookup, out)
	cfg, err := program.Load[Config](args)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		return cfg, srv.UsageError(err)
	}
	return cfg, err
}
