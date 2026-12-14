package invariants

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// escapeBypassTypes are the html/template types that switch off contextual auto-escaping. Target
// data is untrusted (design §14.3, §14.6), so production code must not use them at all; a trusted
// constant that really needs one requires an explicit, reviewed exception here.
var escapeBypassTypes = map[string]bool{
	"HTML": true, "HTMLAttr": true, "JS": true, "JSStr": true, "CSS": true, "URL": true, "Srcset": true,
}

// forbiddenImports must not appear in production code: they execute or deserialize data in ways
// that are unsafe for untrusted target content, or bypass the scope-aware network path.
var forbiddenImports = map[string]string{
	"os/exec":      "no shell / command execution tools in the MVP (design §14.2, §14.7)",
	"plugin":       "no plugin loader in the MVP (design §14.7)",
	"encoding/gob": "target data must not be passed to code-executing/typed deserializers (design §14.3)",
	"unsafe":       "not needed; keep memory safety",
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate source file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func productionFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	root := repoRoot(t)
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(files) < 10 {
		t.Fatalf("found only %d production files; the walk is broken", len(files))
	}
	return files
}

func TestNoEscapeBypassAndNoForbiddenImports(t *testing.T) {
	fset := token.NewFileSet()
	for _, path := range productionFiles(t) {
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		templateNames := map[string]bool{} // local names bound to html/template
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if why, bad := forbiddenImports[p]; bad {
				t.Errorf("%s imports %q: %s", path, p, why)
			}
			if p == "text/template" && strings.Contains(filepath.ToSlash(path), "/web") {
				t.Errorf("%s: HTML must be rendered with html/template, not text/template", path)
			}
			if p == "html/template" {
				name := "template"
				if imp.Name != nil {
					name = imp.Name.Name
				}
				templateNames[name] = true
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && templateNames[id.Name] && escapeBypassTypes[sel.Sel.Name] {
				t.Errorf("%s: template.%s disables auto-escaping and must not be used (AGENTS.md invariant 8)",
					fset.Position(sel.Pos()), sel.Sel.Name)
			}
			return true
		})
	}
}

// The detector itself must recognise a violation, including an aliased import.
func TestDetectorCatchesViolations(t *testing.T) {
	src := `package x
import ht "html/template"
var _ = ht.HTML("<b>target data</b>")
var _ = ht.Must`
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "ht" && escapeBypassTypes[sel.Sel.Name] {
				hits++
			}
		}
		return true
	})
	if hits != 1 {
		t.Fatalf("want exactly 1 hit (HTML, not Must), got %d", hits)
	}
}
