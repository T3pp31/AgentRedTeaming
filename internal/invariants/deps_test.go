package invariants

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// allowedDirectDependencies is the complete list of modules go.mod may require directly
// (AGENTS.md "コーディング規約"). A new dependency is a human decision: it widens the supply chain
// of a tool that holds scan credentials. Adding one therefore means changing this list, which the
// CI guard (scripts/ci/guard.sh) sends to a human.
var allowedDirectDependencies = []string{
	"golang.org/x/net",
	"gopkg.in/yaml.v3",
	"modernc.org/sqlite",
}

// directRequires returns the module paths that goMod requires without an "// indirect" marker.
func directRequires(goMod string) []string {
	var out []string
	inBlock := false
	for _, line := range strings.Split(goMod, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "require (":
			inBlock = true
			continue
		case inBlock && line == ")":
			inBlock = false
			continue
		case strings.HasPrefix(line, "require ") && !strings.HasSuffix(line, "("):
			line = strings.TrimPrefix(line, "require ")
		case !inBlock:
			continue
		}
		if line == "" || strings.HasPrefix(line, "//") || strings.HasSuffix(line, "// indirect") {
			continue
		}
		out = append(out, strings.Fields(line)[0])
	}
	slices.Sort(out)
	return out
}

func TestOnlyAllowedDirectDependencies(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	got := directRequires(string(raw))
	if !slices.Equal(got, allowedDirectDependencies) {
		t.Fatalf("direct dependencies in go.mod: %v\nallowed: %v\nA new dependency needs a human decision (AGENTS.md).", got, allowedDirectDependencies)
	}
	if strings.Contains(string(raw), "\nreplace ") || strings.Contains(string(raw), "\nreplace(") {
		t.Fatal("go.mod must not use replace directives: they swap a dependency for other code")
	}
}

// The parser itself must see every form of a require directive.
func TestDirectRequiresParser(t *testing.T) {
	got := directRequires("module x\n\ngo 1.27\n\nrequire example.test/single v1.0.0\n\nrequire (\n\texample.test/b v1.2.3\n" +
		"\texample.test/a v0.1.0 // pinned\n\texample.test/c v1.0.0 // indirect\n)\n")
	if want := []string{"example.test/a", "example.test/b", "example.test/single"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
