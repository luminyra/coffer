// Package app assembles and runs the coffer process: its configuration, the
// database, the Ward client, telemetry and the servers that srv runs.
package app

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/luminyra/cask"
	"github.com/luminyra/codec/toml"
	"github.com/luminyra/coffer/event"
	"github.com/luminyra/conf"
	"github.com/luminyra/disc"
	"github.com/luminyra/disc/consul"
	dovenats "github.com/luminyra/dove/nats"
	"github.com/luminyra/hail"
	"github.com/luminyra/obs/telemetry"
	"github.com/luminyra/resil"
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
	Limits    Limits          `toml:"limits" env:"LIMITS"`
	Retention Retention       `toml:"retention" env:"RETENTION"`
	MCP       MCP             `toml:"mcp" env:"MCP"`
	// ConsoleURL is where managers decide about invocations; agents whose
	// invocation waits are given a link under it.
	ConsoleURL string `toml:"console_url" env:"CONSOLE_URL" usage:"base URL of the console, for links to approvals"`
	// CORSOrigins are the origins the console is served from, such as
	// https://coffer-console.example.com, unless a proxy serves it on the
	// API's own.
	CORSOrigins []string `toml:"cors_origins" env:"CORS_ORIGINS" usage:"origins the console is served from, when not the API's own"`
	Internal    Internal `toml:"internal" env:"INTERNAL"`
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
	// Ward is how coffer hears of the users and machines whom Ward deletes,
	// to remove their grants and what waits for approval.
	Ward Ward `toml:"ward" env:"WARD"`
	// Events and Webhooks tell others of approvals, over NATS and by webhook
	// to the endpoints in Apps.
	Events   Events   `toml:"events" env:"EVENTS"`
	Webhooks Webhooks `toml:"webhooks" env:"WEBHOOKS"`
	// Apps are the Ward apps that have a webhook. Coffer serves the others
	// just the same.
	Apps []App `toml:"apps" usage:"the webhook of each app"`
}

// Events publishes coffer's events to NATS JetStream.
type Events struct {
	Enabled       bool                `toml:"enabled" env:"ENABLED" usage:"publish the events of approvals to NATS JetStream"`
	NATS          dovenats.Connection `toml:"nats" env:"NATS"`
	SubjectPrefix string              `toml:"subject_prefix" env:"SUBJECT_PREFIX" default:"coffer.events" usage:"what comes before the app and the type in each subject"`
	// Stream is created over <subject_prefix>.> when it is missing.
	Stream      string        `toml:"stream" env:"STREAM" default:"COFFER_EVENTS" usage:"stream of the events, created when missing"`
	MaxAge      time.Duration `toml:"max_age" env:"MAX_AGE" default:"168h" usage:"how long a stream that coffer creates keeps events"`
	Interval    time.Duration `toml:"interval" env:"INTERVAL" default:"1s" usage:"how often committed events are looked for"`
	Concurrency int           `toml:"concurrency" env:"CONCURRENCY" default:"2" usage:"how many lanes of the outbox are published at once"`
	Retention   time.Duration `toml:"retention" env:"RETENTION" default:"1h" usage:"how long published events stay in the database"`
}

// Webhooks tunes the delivery to the apps' webhooks.
type Webhooks struct {
	Interval time.Duration `toml:"interval" env:"INTERVAL" default:"1s" usage:"how often webhooks to send are looked for"`
	Timeout  time.Duration `toml:"timeout" env:"TIMEOUT" default:"15s" usage:"how long an endpoint has to answer"`
	Lifetime time.Duration `toml:"lifetime" env:"LIFETIME" default:"72h" usage:"how long a webhook that keeps failing is tried"`
	// AllowPrivateNetworks lets webhooks reach private, loopback and
	// link-local addresses, which are refused otherwise.
	AllowPrivateNetworks bool `toml:"allow_private_networks" env:"ALLOW_PRIVATE_NETWORKS" usage:"let webhooks reach internal addresses"`
}

// App is a Ward app with a webhook.
type App struct {
	ID      string     `toml:"id"`
	Webhook AppWebhook `toml:"webhook"`
}

// AppWebhook is where an app's events are posted, signed as Standard
// Webhooks describes.
type AppWebhook struct {
	// Enabled turns the webhook on. Off, nothing is sent to it and its other
	// fields are not checked.
	Enabled bool   `toml:"enabled"`
	URL     string `toml:"url"`
	// Secrets sign the requests, whsec_ and base64 of at least 16 bytes. List
	// the old and the new one while a secret rotates.
	Secrets []string `toml:"secrets" secret:"true"`
	// Types are the event types sent, exact or a prefix ending in *, such as
	// approval.*. Empty means every type.
	Types []string `toml:"types"`
}

// endpoints returns the enabled webhooks by app, which Validate has checked.
func (c Config) endpoints() map[string]hail.Endpoint {
	out := map[string]hail.Endpoint{}
	for _, a := range c.Apps {
		if !a.Webhook.Enabled {
			continue
		}
		ep := hail.Endpoint{URL: a.Webhook.URL, Types: a.Webhook.Types}
		for _, s := range a.Webhook.Secrets {
			if secret, err := hail.ParseSecret(s); err == nil {
				ep.Secrets = append(ep.Secrets, secret)
			}
		}
		out[a.ID] = ep
	}
	return out
}

func (c Config) validateEvents() error {
	e, h := c.Events, c.Webhooks
	return veto.All(
		veto.When(e.Enabled, veto.All(
			veto.Field("events.nats.url", e.NATS.URL, veto.Required, dovenats.CheckURL),
			veto.Field("events.stream", e.Stream, veto.Required),
			veto.Field("events.subject_prefix", e.SubjectPrefix, subjectPrefix),
			veto.Field("events.max_age", e.MaxAge, positive),
			veto.Field("events.interval", e.Interval, positive),
			veto.Field("events.retention", e.Retention, positive),
			veto.Field("events.concurrency", e.Concurrency, veto.Min(1)),
		)),
		veto.Field("webhooks.interval", h.Interval, positive),
		veto.Field("webhooks.timeout", h.Timeout, positive),
		veto.Field("webhooks.lifetime", h.Lifetime, positive),
		veto.Field("apps", c.Apps, func(apps []App) error {
			seen := map[string]bool{}
			for _, a := range apps {
				if a.ID == "" || strings.Contains(a.ID, "/") || seen[a.ID] {
					return veto.Fail("APP", "each needs an id of its own")
				}
				seen[a.ID] = true
				if err := a.Webhook.validate(); err != nil {
					return fmt.Errorf("the webhook of %s: %w", a.ID, err)
				}
			}
			return nil
		}),
	)
}

func (w AppWebhook) validate() error {
	if !w.Enabled {
		return nil
	}
	return veto.All(
		veto.Field("url", w.URL, func(s string) error {
			if u, err := url.Parse(s); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
				return veto.Fail("URL", "must be an http or https URL")
			}
			return nil
		}),
		veto.Field("secrets", w.Secrets, func(list []string) error {
			if len(list) == 0 {
				return veto.Fail("SECRET", "must list a whsec_ secret")
			}
			return whsec(list)
		}),
		veto.Field("types", w.Types, func(list []string) error {
			for _, p := range list {
				if !slices.ContainsFunc(event.Types, func(t event.Type) bool { return t.Matches(p) }) {
					return veto.Fail("TYPE", "has "+p+", which matches no event of coffer")
				}
			}
			return nil
		}),
	)
}

func subjectPrefix(s string) error {
	if s == "" || strings.ContainsAny(s, " *>") {
		return veto.Fail("SUBJECT", "must be a NATS subject without wildcards")
	}
	return nil
}

// Ward receives Ward's events of deletions, over NATS, by webhook, or both:
// an event that comes twice is acted on once.
type Ward struct {
	Events  WardEvents  `toml:"events" env:"EVENTS"`
	Webhook WardWebhook `toml:"webhook" env:"WEBHOOK"`
	// SecretKeys are the apps' secret keys at Ward that only read, rk_, by app
	// ID, with which "coffer principal delete" asks who was deleted. The coffer
	// that serves does not use them. A full key, sk_, is refused: it could give
	// a user of the app any role.
	SecretKeys map[string]string `toml:"secret_keys" secret:"true" usage:"the apps' rk_ keys at Ward, which only read, by app ID, for coffer principal delete"`
}

// WardEvents reads user.deleted and machine.deleted from Ward's stream in
// NATS JetStream.
type WardEvents struct {
	Enabled bool `toml:"enabled" env:"ENABLED" usage:"remove the grants and waiting requests of whom Ward deletes, as its events in NATS tell"`
	// NATS is Ward's NATS. coffer connects in the background, so that it
	// starts without it.
	NATS          dovenats.Connection `toml:"nats" env:"NATS"`
	Stream        string              `toml:"stream" env:"STREAM" default:"WARD_EVENTS" usage:"Ward's stream"`
	SubjectPrefix string              `toml:"subject_prefix" env:"SUBJECT_PREFIX" default:"ward.events" usage:"Ward's nats.subject_prefix"`
	// Group names the durable consumer that coffer's replicas share.
	Group string `toml:"group" env:"GROUP" default:"coffer" usage:"name of coffer's durable consumer"`
}

// WardWebhook receives the same events as webhooks on the internal listener,
// for a deployment where coffer does not reach Ward's NATS.
type WardWebhook struct {
	Path string `toml:"path" env:"PATH" default:"/hooks/ward" usage:"where Ward posts, on the internal listener"`
	// Secrets are the whsec_ secrets of webhooks that take the events of
	// every app coffer serves.
	Secrets []string `toml:"secrets" env:"SECRETS" secret:"true" usage:"whsec_ secrets of Ward's webhooks for every app; one turns the webhook on"`
	// AppSecrets are the whsec_ secrets of each app's own webhooks, by app
	// ID.
	AppSecrets map[string][]string `toml:"app_secrets" secret:"true" usage:"whsec_ secrets of each app's own webhooks, by app ID"`
}

// configured reports whether there is a secret.
func (w WardWebhook) configured() bool { return len(w.Secrets)+len(w.AppSecrets) > 0 }

// hookPath is a path that is no pattern of http.ServeMux.
var hookPath = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)

// readsOnly checks that key looks like a secret key of app at Ward that only
// reads. [Check] asks Ward whether it is one.
func readsOnly(app, key string) error {
	switch {
	case strings.HasPrefix(key, "sk_"):
		return veto.Fail("SECRET", "has a full key for "+app+", sk_, which can change users: make one at Ward that only reads, rk_, and revoke this one if nothing else uses it")
	case !strings.HasPrefix(key, "rk_"):
		return veto.Fail("SECRET", "has no key for "+app+" that Ward issued and that only reads, starting with rk_")
	}
	return nil
}

func (c Config) validateWard() error {
	e, h := c.Ward.Events, c.Ward.Webhook
	return veto.All(
		veto.Field("ward.secret_keys", c.Ward.SecretKeys, func(m map[string]string) error {
			for _, app := range slices.Sorted(maps.Keys(m)) {
				if err := readsOnly(app, m[app]); err != nil {
					return err
				}
			}
			return nil
		}),
		veto.When(e.Enabled, veto.All(
			veto.Field("ward.events.nats.url", e.NATS.URL, veto.Required, dovenats.CheckURL),
			veto.Field("ward.events.stream", e.Stream, veto.Required),
			veto.Field("ward.events.subject_prefix", e.SubjectPrefix, subjectPrefix),
			veto.Field("ward.events.group", e.Group, func(s string) error {
				if s == "" || strings.ContainsAny(s, " .*>") {
					return veto.Fail("GROUP", "must be a name without spaces, dots and wildcards")
				}
				return nil
			}),
		)),
		veto.When(h.configured(), veto.All(
			veto.Field("ward.webhook.path", h.Path, func(s string) error {
				if !hookPath.MatchString(s) || slices.Contains([]string{"/livez", "/readyz", "/metrics"}, s) {
					return veto.Fail("PATH", "must be a path of its own on the internal listener, such as /hooks/ward")
				}
				return nil
			}),
			veto.Field("internal.disabled", c.Internal.Disabled, func(off bool) error {
				if off {
					return veto.Fail("WEBHOOK", "leaves ward.webhook without its listener")
				}
				return nil
			}),
			veto.Field("ward.webhook.secrets", h.Secrets, whsec),
			veto.Field("ward.webhook.app_secrets", h.AppSecrets, func(m map[string][]string) error {
				for app, list := range m {
					if len(list) == 0 {
						return veto.Fail("SECRET", "has no secret for "+app)
					}
					if err := whsec(list); err != nil {
						return err
					}
				}
				return nil
			}),
		)),
	)
}

// whsec checks webhook secrets, without naming them.
func whsec(list []string) error {
	for _, s := range list {
		if _, err := hail.ParseSecret(s); err != nil {
			return veto.Fail("SECRET", "must be whsec_ and base64 of at least 16 bytes")
		}
	}
	return nil
}

// Limits bound what a runaway agent can use up.
type Limits struct {
	PerCaller     resil.LimiterConfig `toml:"per_caller" env:"PER_CALLER" default:"60/1m burst=60" usage:"requests of one agent"`
	PerCredential resil.LimiterConfig `toml:"per_credential" env:"PER_CREDENTIAL" default:"300/1m burst=300" usage:"provider requests with one credential, by all callers"`
}

// Retention is how long coffer keeps what invocations carry.
type Retention struct {
	Results time.Duration `toml:"results" env:"RESULTS" default:"168h" usage:"how long results are kept, encrypted"`
	Params  time.Duration `toml:"params" env:"PARAMS" default:"2160h" usage:"how long parameters are kept, such as the text of a comment"`
}

// MCP serves the actions as MCP tools at /mcp of the API's address.
type MCP struct {
	Enabled bool `toml:"enabled" env:"ENABLED" usage:"serve MCP at /mcp"`
	// Hosts are the names clients reach coffer by. Behind a proxy on the
	// same machine they are needed; without them only loopback names are
	// accepted there, against DNS rebinding.
	Hosts []string `toml:"hosts" env:"HOSTS" usage:"accepted Host headers of MCP requests, such as coffer.example.com"`
}

// Internal serves /livez, /readyz and /metrics, and Ward's webhook, which
// clients must not reach.
type Internal struct {
	Addr     string `toml:"addr" env:"ADDR" default:"127.0.0.1:8175" usage:"address of /livez, /readyz and /metrics"`
	Disabled bool   `toml:"disabled" env:"DISABLED" usage:"serve no internal listener"`
}

// consoleOrigin reports whether o is an origin that a browser sends and that
// nobody on the way can speak for: HTTPS, or HTTP on this machine. Whoever
// changes a page served over HTTP elsewhere has the token of whoever opens it.
func consoleOrigin(o string) bool {
	u, err := url.Parse(o)
	if err != nil || u.Host == "" || o != u.Scheme+"://"+strings.ToLower(u.Host) || strings.ContainsAny(u.Host, "*,") || strings.HasSuffix(u.Host, ":") {
		return false
	}
	switch u.Scheme {
	case "https":
		return u.Port() != "443"
	case "http":
		ip, err := netip.ParseAddr(u.Hostname())
		return u.Port() != "80" && (u.Hostname() == "localhost" || err == nil && ip.IsLoopback())
	}
	return false
}

// Validate checks the keys and Ward's origin that are set, without
// reporting their values; the required tags report the missing ones.
func (c Config) Validate() error {
	return veto.All(
		veto.Field("retention.results", c.Retention.Results, positive),
		veto.Field("retention.params", c.Retention.Params, func(d time.Duration) error {
			if d < 48*time.Hour {
				return veto.Fail("RETENTION", "must be at least 48h: a request may wait for approval for a day")
			}
			return nil
		}),
		veto.Field("console_url", c.ConsoleURL, func(s string) error {
			u, err := url.Parse(s)
			if s != "" && (err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "") {
				return veto.Fail("URL", "must be an http or https URL without a query")
			}
			return nil
		}),
		veto.Field("cors_origins", c.CORSOrigins, func(origins []string) error {
			if slices.ContainsFunc(origins, func(o string) bool { return !consoleOrigin(o) }) {
				return veto.Fail("ORIGIN", "must be HTTPS origins such as https://coffer-console.example.com, or HTTP on loopback, written as browsers do: in lower case, without a path, a wildcard or the default port")
			}
			return nil
		}),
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
		c.validateWard(),
		c.validateEvents(),
	)
}

func positive(d time.Duration) error {
	if d <= 0 {
		return veto.Fail("DURATION", "must be positive")
	}
	return nil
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
