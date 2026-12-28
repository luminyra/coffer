package action

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/luminyra/coffer/internal/domain"
)

// ErrParams is a refused set of parameters. Its message is for the caller
// and names parameters, never their values.
var ErrParams = domain.ErrParams

func paramError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrParams, fmt.Sprintf(format, args...))
}

var idPattern = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

// ValidID reports whether s is the value of an id parameter in its only
// form: a positive decimal number without leading zeros.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// Params are checked parameters: strings, int64s and booleans.
type Params map[string]any

// Canonical returns the parameters as JSON in the one form that digests
// cover: members in order, no space.
func (p Params) Canonical() []byte {
	b, err := json.Marshal(map[string]any(p), json.Deterministic(true))
	if err != nil {
		panic("action: " + err.Error()) // strings, integers and booleans
	}
	return b
}

// Bind checks raw, a JSON object, against the action's parameters. It
// refuses what the action does not describe, so what the caller sent, what
// an approver reads and what is sent are the same.
func (a *Action) Bind(raw []byte) (Params, error) {
	var members map[string]jsontext.Value
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return nil, paramError("not a JSON object with distinct members")
	}
	out := Params{}
	for _, name := range slices.Sorted(maps.Keys(members)) {
		p, ok := a.Params[name]
		if !ok {
			return nil, paramError("%q is not a parameter of %s", strings.ToValidUTF8(name[:min(len(name), 40)], "?"), a.name)
		}
		v, err := p.bind(members[name])
		if err != nil {
			return nil, paramError("%s %s", name, err)
		}
		out[name] = v
	}
	for _, name := range slices.Sorted(maps.Keys(a.Params)) {
		if _, set := out[name]; !set && a.Params[name].Required {
			return nil, paramError("%s is required", name)
		}
	}
	return out, nil
}

func (p Param) bind(raw jsontext.Value) (any, error) {
	switch p.Type {
	case "id":
		s := string(raw)
		if raw.Kind() == '"' {
			if json.Unmarshal(raw, &s) != nil {
				return nil, errors.New("must be an ID")
			}
		}
		if !ValidID(s) {
			return nil, errors.New("must be a positive decimal ID")
		}
		return s, nil
	case "integer":
		var n int64
		if raw.Kind() != '0' || json.Unmarshal(raw, &n) != nil {
			return nil, errors.New("must be an integer")
		}
		if n < p.Min || n > p.Max {
			return nil, fmt.Errorf("must be from %d to %d", p.Min, p.Max)
		}
		return n, nil
	case "boolean":
		var b bool
		if json.Unmarshal(raw, &b) != nil || raw.Kind() == 'n' {
			return nil, errors.New("must be true or false")
		}
		return b, nil
	}
	var s string
	if raw.Kind() != '"' || json.Unmarshal(raw, &s) != nil {
		return nil, errors.New("must be a string")
	}
	if s == "" || int64(len(s)) > p.Max {
		return nil, fmt.Errorf("must have from 1 to %d bytes", p.Max)
	}
	if len(p.Values) > 0 && !slices.Contains(p.Values, s) {
		return nil, fmt.Errorf("must be one of %s", strings.Join(p.Values, ", "))
	}
	for i, r := range s {
		// A carriage return ends a line only before a line feed. Alone it
		// may overwrite the line where it is shown.
		if p.Type == "text" && (r == '\n' || r == '\t' || r == '\r' && strings.HasPrefix(s[i+1:], "\n")) {
			continue
		}
		// It would mislead whoever approves the call.
		if misleads(r) {
			return nil, fmt.Errorf("has the character U+%04X, which is not allowed", r)
		}
	}
	return s, nil
}

// Scopes returns the names of the parameters that a grant confines, in
// order.
func (a *Action) Scopes() []string {
	var out []string
	for _, name := range slices.Sorted(maps.Keys(a.Params)) {
		if a.Params[name].Scope {
			out = append(out, name)
		}
	}
	return out
}

// request returns the escaped path, the query and the body of a call.
func (a *Action) request(params Params) (path, query string, body []byte) {
	var b strings.Builder
	for s := range strings.SplitSeq(a.Path[1:], "/") {
		b.WriteByte('/')
		if name, ok := placeholder(s); ok {
			s = url.PathEscape(text(params[name]))
		}
		b.WriteString(s)
	}
	q, fields := url.Values{}, map[string]any{}
	for name, v := range params {
		switch a.Params[name].In {
		case "query":
			q.Set(name, text(v))
		case "body":
			fields[name] = v
		}
	}
	if a.Effect == Write && a.Method != "DELETE" {
		body = Params(fields).Canonical()
	}
	return b.String(), q.Encode(), body
}

func text(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case int64:
		return strconv.FormatInt(v, 10)
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}

// Schema returns the JSON Schema of the parameters.
func (a *Action) Schema() map[string]any {
	properties, required := map[string]any{}, []string{}
	for _, name := range slices.Sorted(maps.Keys(a.Params)) {
		p := a.Params[name]
		s := map[string]any{"description": p.Description}
		switch p.Type {
		case "id":
			s["type"], s["pattern"] = "string", idPattern.String()
		case "integer":
			s["type"], s["minimum"], s["maximum"] = "integer", p.Min, p.Max
		case "boolean":
			s["type"] = "boolean"
		default:
			s["type"], s["minLength"] = "string", 1
			if len(p.Values) > 0 {
				s["enum"] = p.Values
			} else {
				s["maxLength"] = p.Max
			}
		}
		properties[name] = s
		if p.Required {
			required = append(required, name)
		}
	}
	return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
}
