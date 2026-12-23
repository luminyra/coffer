// Package action describes the operations coffer performs with a credential
// and performs them. An action is data: a fixed origin, a method, a path
// with typed parameters and the fields of the response that may be returned.
// One engine checks, sends and filters all of them, so a new action adds a
// description and no code that could forget a check.
//
// Whoever writes a description decides where a secret goes. Descriptions
// are therefore compiled in, and no API changes them.
package action

import (
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/luminyra/codec/toml"
)

//go:embed github.toml
var github []byte

// Effect is what an action does at the provider.
type Effect string

// The effects of actions. A write is approved by a person unless its grant
// says otherwise, and is never sent twice.
const (
	Read  Effect = "read"
	Write Effect = "write"
)

// Catalog is the set of providers and actions.
type Catalog struct {
	Providers map[string]*Provider `toml:"providers"`
	Actions   map[string]*Action   `toml:"actions"`
}

// Provider is a service that credentials belong to. Its origin is the only
// place its credentials are ever sent: https and a public host name.
type Provider struct {
	Title  string `toml:"title"`
	Origin string `toml:"origin"`
	// Auth is how a request carries the credential: bearer.
	Auth    string            `toml:"auth"`
	Headers map[string]string `toml:"headers"`
	// RequestID is the response header with the provider's ID of a request.
	RequestID string `toml:"request_id"`
	// Check is a path whose GET tells whether a credential is accepted.
	Check string `toml:"check"`
	// Params are the parameters that several actions share. An action whose
	// path names one and that does not describe it itself takes it from
	// here.
	Params map[string]Param `toml:"params"`

	origin *url.URL
}

// Action is one operation.
type Action struct {
	Title       string `toml:"title"`
	Description string `toml:"description"`
	Provider    string `toml:"provider"`
	// Version changes whenever what the action may do changes. Grants and
	// approvals name it.
	Version int64  `toml:"version"`
	Effect  Effect `toml:"effect"`
	Method  string `toml:"method"`
	// Path is a path under the origin with {parameters} as whole segments.
	Path   string           `toml:"path"`
	Params map[string]Param `toml:"params"`
	// List says that the response is an array, or an object with one at
	// Items. Skip drops the elements in which the field is set.
	List  bool   `toml:"list"`
	Items string `toml:"items"`
	Skip  string `toml:"skip"`
	// Paged adds the page and per_page parameters.
	Paged bool `toml:"paged"`
	// Returns are the fields returned, as dotted paths; everything else is
	// left out.
	Returns []string `toml:"returns"`

	name   string
	fields *field
}

// Name is the action's name, such as github.issues.list.
func (a *Action) Name() string { return a.name }

// Param is a parameter of an action.
type Param struct {
	// In is where the value goes: path, query or body. There is no way to
	// put a parameter in a header, the host or next to the credential.
	In string `toml:"in"`
	// Type is id (a positive decimal number, kept as a string), integer,
	// string (one line), text (several lines) or boolean.
	Type        string `toml:"type"`
	Description string `toml:"description"`
	// Scope marks a parameter that a grant must confine to listed values.
	// It is in the path, where the provider cannot overlook it.
	Scope bool `toml:"scope"`
	// Within names the scope that a path parameter without one of its own
	// belongs to: a segment before it, inside which the provider looks its
	// value up, as it does an issue's number in a repository. Every path
	// parameter is a scope or says this, since a grant would not confine it
	// otherwise.
	Within   string `toml:"within"`
	Required bool   `toml:"required"`
	// Min and Max bound an integer, and Max the bytes of a string.
	Min    int64    `toml:"min"`
	Max    int64    `toml:"max"`
	Values []string `toml:"values"`

	// Resolve is a path that finds the ID behind a name people use, such as
	// a repository's; {value} is the name, whose slashes separate segments.
	Resolve        string `toml:"resolve"`
	ResolvePattern string `toml:"resolve_pattern"`
	ResolveID      string `toml:"resolve_id"`
	ResolveLabel   string `toml:"resolve_label"`

	resolvable *regexp.Regexp
}

// field is a node of the tree of returned fields; one without children is
// returned.
type field struct{ children map[string]*field }

// Builtin returns the actions compiled into coffer.
func Builtin() (*Catalog, error) { return Parse(github) }

// Parse reads and checks a catalog.
func Parse(data []byte) (*Catalog, error) {
	var c Catalog
	var keys map[string]any
	if err := errors.Join(toml.Unmarshal(data, &c), toml.Unmarshal(data, &keys)); err != nil {
		return nil, fmt.Errorf("actions: %w", err)
	}
	// A misspelled key, such as that of a scope, must not pass for one that
	// was left out.
	if unknown := unknownKeys(keys, reflect.TypeFor[Catalog](), ""); len(unknown) > 0 {
		return nil, fmt.Errorf("actions: unknown keys %s", strings.Join(unknown, ", "))
	}
	if err := c.prepare(); err != nil {
		return nil, fmt.Errorf("actions: %w", err)
	}
	return &c, nil
}

// unknownKeys returns the keys of v that t, a struct or a map of them, has
// no field for.
func unknownKeys(v any, t reflect.Type, at string) []string {
	table, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	var out []string
	for _, key := range slices.Sorted(maps.Keys(table)) {
		if t.Kind() == reflect.Map {
			out = append(out, unknownKeys(table[key], t.Elem(), at+key+".")...)
			continue
		}
		known := false
		for f := range t.Fields() {
			if f.Tag.Get("toml") == key {
				known = true
				out = append(out, unknownKeys(table[key], f.Type, at+key+".")...)
			}
		}
		if !known {
			out = append(out, at+key)
		}
	}
	return out
}

// Action returns the action of a name, or nil.
func (c *Catalog) Action(name string) *Action { return c.Actions[name] }

// Names returns the names of the actions in order.
func (c *Catalog) Names() []string { return slices.Sorted(maps.Keys(c.Actions)) }

var (
	actionName   = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9_]*){1,3}$`)
	providerName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	paramName    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
	fieldPath    = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`)
	// A last label that begins with a letter rules out every way to write
	// an IPv4 address.
	hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]([a-z0-9-]*[a-z0-9])?$`)
	segment  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// headers are those that a description may set, spelled like this. Others
// could change the method, the host or the account that a request is for.
var headers = []string{"Accept", "X-GitHub-Api-Version"}

// Parameters that every paged action has.
var paging = map[string]Param{
	"page":     {In: "query", Type: "integer", Min: 1, Max: 10000, Description: "Page to return, from 1"},
	"per_page": {In: "query", Type: "integer", Min: 1, Max: 100, Description: "Entries per page, at most 100; 30 unless set"},
}

// maxText bounds the strings of parameters without a maximum of their own.
const maxText = 1024

func (c *Catalog) prepare() error {
	var problems []error
	bad := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	for name, p := range c.Providers {
		u, err := url.Parse(p.Origin)
		switch {
		case !providerName.MatchString(name):
			bad("provider %q: bad name", name)
		case err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.String() != p.Origin:
			bad("provider %s: the origin must be https and a host", name)
		case !publicHost(u.Host):
			bad("provider %s: the origin must be a public host name in lower case, without a port", name)
		case p.Auth != "bearer":
			bad("provider %s: unknown auth %q", name, p.Auth)
		case literalPath(p.Check) != nil:
			bad("provider %s: check: %w", name, literalPath(p.Check))
		}
		for h := range p.Headers {
			if !slices.Contains(headers, h) {
				bad("provider %s: header %q is not one that descriptions may set", name, h)
			}
		}
		p.origin = u
	}
	for name, a := range c.Actions {
		a.name = name
		if err := a.prepare(c); err != nil {
			bad("%s: %w", name, err)
		}
	}
	if len(c.Actions) == 0 {
		bad("no actions")
	}
	return errors.Join(problems...)
}

// publicHost reports whether host is a name that can be a public service's.
// The engine refuses other addresses and ports when it connects, and also
// checks what the name resolves to; this tells whoever writes a description
// sooner.
func publicHost(host string) bool {
	if !hostName.MatchString(host) {
		return false
	}
	return !slices.ContainsFunc([]string{".localhost", ".localdomain", ".local", ".internal", ".intranet", ".lan", ".home", ".corp", ".private", ".home.arpa"}, func(zone string) bool {
		return strings.HasSuffix(host, zone)
	})
}

func literalPath(path string) error {
	if !strings.HasPrefix(path, "/") {
		return errors.New("a path starts with /")
	}
	for s := range strings.SplitSeq(path[1:], "/") {
		if !segment.MatchString(s) || s == "." || s == ".." {
			return fmt.Errorf("bad path segment %q", s)
		}
	}
	return nil
}

func (a *Action) prepare(c *Catalog) error {
	var problems []error
	bad := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	if !actionName.MatchString(a.name) || !strings.HasPrefix(a.name, a.Provider+".") {
		bad("the name must start with the provider's")
	}
	if c.Providers[a.Provider] == nil {
		bad("unknown provider %q", a.Provider)
	}
	if a.Title == "" || a.Description == "" || a.Version < 1 {
		bad("a title, a description and a version are required")
	}
	switch {
	case a.Effect == Read && a.Method == http.MethodGet:
	case a.Effect == Write && slices.Contains([]string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}, a.Method):
	default:
		bad("method %s does not have effect %q", a.Method, a.Effect)
	}
	if a.Params == nil {
		a.Params = map[string]Param{}
	}
	if a.Paged {
		if !a.List || a.Effect != Read {
			bad("only lists have pages")
		}
		for name, p := range paging {
			if _, taken := a.Params[name]; taken {
				bad("parameter %s is paging's", name)
			}
			a.Params[name] = p
		}
	}
	inPath := map[string]int{}
	var order []string
	if !strings.HasPrefix(a.Path, "/") {
		bad("a path starts with /")
	}
	for s := range strings.SplitSeq(strings.TrimPrefix(a.Path, "/"), "/") {
		if name, ok := placeholder(s); ok {
			inPath[name]++
			order = append(order, name)
			if _, own := a.Params[name]; !own && c.Providers[a.Provider] != nil {
				if shared, ok := c.Providers[a.Provider].Params[name]; ok {
					a.Params[name] = shared
				}
			}
		} else if literalPath("/"+s) != nil {
			bad("bad path segment %q", s)
		}
	}
	scoped := false
	for name, p := range a.Params {
		if err := p.prepare(a); err != nil {
			bad("parameter %s: %w", name, err)
		}
		if !paramName.MatchString(name) {
			bad("bad parameter name %q", name)
		}
		if want := p.In == "path"; want != (inPath[name] == 1) {
			bad("parameter %s must be in the path exactly once if it says so", name)
		}
		scoped = scoped || p.Scope
		delete(inPath, name)
		a.Params[name] = p
	}
	for name := range inPath {
		bad("path parameter %s is not described", name)
	}
	for i, name := range order {
		p := a.Params[name]
		if p.Scope == (p.Within != "") {
			bad("path parameter %s must either be a scope or say within which one it is", name)
		}
		if p.Within != "" && (!slices.Contains(order[:i], p.Within) || !a.Params[p.Within].Scope) {
			bad("path parameter %s: %s is not a scope before it", name, p.Within)
		}
	}
	// Without one, a grant would reach everything the credential does.
	if !scoped {
		bad("no parameter is a scope")
	}
	if a.Items != "" && (!a.List || !fieldPath.MatchString(a.Items)) || a.Skip != "" && (!a.List || !fieldPath.MatchString(a.Skip)) {
		bad("items and skip are fields of lists")
	}
	a.fields = &field{children: map[string]*field{}}
	if len(a.Returns) == 0 {
		bad("no fields are returned")
	}
	for _, path := range a.Returns {
		if !fieldPath.MatchString(path) || !a.fields.add(strings.Split(path, ".")) {
			bad("bad or repeated field %q", path)
		}
	}
	return errors.Join(problems...)
}

// add adds a path and reports whether it neither repeats, contains nor
// extends another.
func (f *field) add(path []string) bool {
	child, there := f.children[path[0]]
	if len(path) == 1 {
		if !there {
			f.children[path[0]] = &field{}
		}
		return !there
	}
	if there && child.children == nil {
		return false
	}
	if !there {
		child = &field{children: map[string]*field{}}
		f.children[path[0]] = child
	}
	return child.add(path[1:])
}

func placeholder(segment string) (string, bool) {
	name, ok := strings.CutPrefix(segment, "{")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(name, "}")
}

func (p *Param) prepare(a *Action) error {
	switch p.In {
	case "path":
		p.Required = true
		// A free string in a path could leave the resource it names.
		if p.Type != "id" && p.Type != "integer" {
			return errors.New("a path takes only an id or an integer")
		}
	case "query":
		if p.Type == "text" {
			return errors.New("text goes in the body")
		}
	case "body":
		if a.Effect != Write {
			return errors.New("only a write has a body")
		}
	default:
		return fmt.Errorf("unknown place %q", p.In)
	}
	switch p.Type {
	case "id", "boolean":
	case "integer":
		if p.Max == 0 {
			p.Max = 1<<53 - 1
		}
		if p.Min > p.Max {
			return errors.New("min is over max")
		}
	case "string", "text":
		if p.Max == 0 {
			p.Max = maxText
		}
	default:
		return fmt.Errorf("unknown type %q", p.Type)
	}
	if p.Scope && (p.Type != "id" || !p.Required) {
		return errors.New("a scope is a required id")
	}
	if (p.Scope || p.Within != "") && p.In != "path" {
		return errors.New("only a path has scopes, and parameters within one")
	}
	if len(p.Values) > 0 && p.Type != "string" {
		return errors.New("only a string has values")
	}
	if p.Resolve == "" {
		return nil
	}
	if !p.Scope || !strings.HasSuffix(p.Resolve, "/{value}") || literalPath(strings.TrimSuffix(p.Resolve, "/{value}")) != nil ||
		!fieldPath.MatchString(p.ResolveID) || !fieldPath.MatchString(p.ResolveLabel) || !strings.HasPrefix(p.ResolvePattern, "^") || !strings.HasSuffix(p.ResolvePattern, "$") {
		return errors.New("bad resolve")
	}
	var err error
	p.resolvable, err = regexp.Compile(p.ResolvePattern)
	return err
}
