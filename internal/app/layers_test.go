package app

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const module = "github.com/luminyra/coffer"

// TestLayers keeps the hexagon's dependencies pointing inward:
//   - internal/domain depends on no other internal layer and no SQL/HTTP/infra packages.
//   - internal/application depends only on internal/domain (never internal/port or internal/adapter),
//     and imports no SQL, HTTP, or adapter infrastructure packages.
//   - internal/port depends only on internal/application and internal/domain (never internal/adapter).
//   - internal/adapter depends only on internal/application and internal/domain (never internal/port).
//   - None of the 4 inner layers may import internal/app or the root facade.
func TestLayers(t *testing.T) {
	allImports, internalDeps := parseImports(t, "../..")

	rules := []struct{ from, to string }{
		{"internal/port", "internal/adapter"},
		{"internal/port", "internal/app"},
		{"internal/adapter", "internal/port"},
		{"internal/adapter", "internal/app"},
		{"internal/application", "internal/adapter"},
		{"internal/application", "internal/port"},
		{"internal/application", "internal/app"},
		{"internal/domain", "internal/adapter"},
		{"internal/domain", "internal/port"},
		{"internal/domain", "internal/application"},
		{"internal/domain", "internal/app"},
	}

	forbiddenDomain := []string{
		"database/sql",
		"net/http",
		"github.com/luminyra/cask",
		"github.com/luminyra/wake",
		"github.com/luminyra/dove",
		"github.com/luminyra/hail",
		"github.com/luminyra/dock",
		"github.com/luminyra/trans",
		"github.com/luminyra/seal",
		"github.com/luminyra/resil",
		"github.com/luminyra/memo",
		"github.com/luminyra/conc",
		"github.com/luminyra/ward/authz",
	}

	forbiddenApplication := []string{
		"database/sql",
		"net/http",
		"github.com/luminyra/cask",
		"github.com/luminyra/dove",
		"github.com/luminyra/hail",
		"github.com/luminyra/dock",
		"github.com/luminyra/trans",
		"github.com/luminyra/seal",
		"github.com/luminyra/resil",
		"github.com/luminyra/writ/writsql",
		"github.com/luminyra/ward/authz",
	}

	checked := 0
	for _, pkg := range sortedKeys(internalDeps) {
		// Inner layers must never import the root facade package.
		if inLayer(pkg, "internal/domain") || inLayer(pkg, "internal/application") || inLayer(pkg, "internal/port") || inLayer(pkg, "internal/adapter") {
			if slices.Contains(allImports[pkg], module) {
				t.Errorf("%s imports root facade %s", pkg, module)
			}
		}
		for _, r := range rules {
			if !inLayer(pkg, r.from) {
				continue
			}
			checked++
			if path, ok := reaches(internalDeps, pkg, r.to); ok {
				t.Errorf("%s depends on %s: %s", pkg, r.to, strings.Join(path, " -> "))
			}
		}
		if inLayer(pkg, "internal/domain") {
			for _, imp := range allImports[pkg] {
				for _, bad := range forbiddenDomain {
					if imp == bad || strings.HasPrefix(imp, bad+"/") {
						t.Errorf("domain package %s imports forbidden infrastructure package %s", pkg, imp)
					}
				}
			}
		}
		if inLayer(pkg, "internal/application") {
			for _, imp := range allImports[pkg] {
				for _, bad := range forbiddenApplication {
					if imp == bad || strings.HasPrefix(imp, bad+"/") {
						t.Errorf("application package %s imports forbidden infrastructure package %s", pkg, imp)
					}
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no package checked; the module was not found")
	}
}

func inLayer(pkg, layer string) bool {
	return pkg == layer || strings.HasPrefix(pkg, layer+"/")
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func parseImports(t *testing.T, root string) (all, internal map[string][]string) {
	t.Helper()
	all = map[string][]string{}
	internal = map[string][]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "testdata" || name == "event" || name == "sdk") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		pkg := filepath.ToSlash(rel)
		if _, ok := all[pkg]; !ok {
			all[pkg] = nil
			internal[pkg] = nil
		}
		for _, spec := range f.Imports {
			p, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if !slices.Contains(all[pkg], p) {
				all[pkg] = append(all[pkg], p)
			}
			if dep, ok := strings.CutPrefix(p, module+"/"); ok && !slices.Contains(internal[pkg], dep) {
				internal[pkg] = append(internal[pkg], dep)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return all, internal
}

func reaches(imports map[string][]string, pkg, layer string) ([]string, bool) {
	seen := map[string]bool{pkg: true}
	var walk func(p string, path []string) ([]string, bool)
	walk = func(p string, path []string) ([]string, bool) {
		for _, dep := range imports[p] {
			next := append(slices.Clip(path), dep)
			if inLayer(dep, layer) {
				return next, true
			}
			if seen[dep] {
				continue
			}
			seen[dep] = true
			if found, ok := walk(dep, next); ok {
				return found, true
			}
		}
		return nil, false
	}
	return walk(pkg, []string{pkg})
}
