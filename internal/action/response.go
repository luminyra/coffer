package action

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
)

// project keeps of v only the described fields. A described field that
// holds an object is left out: its members were not described.
func (f *field) project(v any) (any, bool) {
	switch v := v.(type) {
	case []any:
		out := make([]any, 0, len(v))
		for _, e := range v {
			if kept, ok := f.project(e); ok {
				out = append(out, kept)
			}
		}
		return out, true
	case map[string]any:
		if f.children == nil {
			return nil, false
		}
		out := map[string]any{}
		for name, child := range f.children {
			if member, there := v[name]; there {
				if kept, ok := child.project(member); ok {
					out[name] = kept
				}
			}
		}
		return out, true
	}
	// A scalar where an object was described, such as null, says nothing
	// unless it is null.
	return v, f.children == nil || v == nil
}

// lookup returns the value at a dotted path.
func lookup(v any, path string) any {
	for name := range strings.SplitSeq(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[name]
	}
	return v
}

// scanner finds a secret in text, in the forms in which a service might
// repeat it.
type scanner struct{ exact, folded []string }

func newScanner(secret string) scanner {
	s := scanner{
		exact:  []string{secret, url.QueryEscape(secret), url.PathEscape(secret)},
		folded: []string{hex.EncodeToString([]byte(secret))},
	}
	// Base64 of a longer text that holds the secret depends on where in a
	// group of three bytes the secret starts. Only the characters that the
	// secret alone decides are searched for.
	for shift := range 3 {
		padded := append(make([]byte, shift), secret...)
		first, last := (shift*8+5)/6, len(padded)*8/6
		for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			s.exact = append(s.exact, enc.EncodeToString(padded)[first:last])
		}
	}
	return s
}

func (s scanner) text(t string) bool {
	for _, needle := range s.exact {
		if strings.Contains(t, needle) {
			return true
		}
	}
	lower := strings.ToLower(t)
	for _, needle := range s.folded {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// found reports whether the secret is in any string of v.
func (s scanner) found(v any) bool {
	switch v := v.(type) {
	case string:
		return s.text(v)
	case json.Number:
		return s.text(v.String())
	case []any:
		for _, e := range v {
			if s.found(e) {
				return true
			}
		}
	case map[string]any:
		for name, e := range v {
			if s.text(name) || s.found(e) {
				return true
			}
		}
	}
	return false
}
