package cli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/cli"
)

func examples(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "examples")
}

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cli.Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestScopeHashMatchesExampleManifests(t *testing.T) {
	ex := examples(t)
	for target, manifest := range map[string]string{
		"targets/lab.yaml":             "authorization/local-lab.yaml",
		"targets/example-staging.yaml": "authorization/example-staging.yaml",
		"targets/host-lab.yaml":        "authorization/host-lab.yaml",
	} {
		code, out, errs := run("target", "scope-hash", "-c", filepath.Join(ex, target))
		if code != cli.ExitOK {
			t.Fatal(errs)
		}
		m, _ := os.ReadFile(filepath.Join(ex, manifest))
		if !strings.Contains(string(m), strings.TrimSpace(out)) {
			t.Errorf("%s: example manifest scope_hash is stale (want %s)", manifest, strings.TrimSpace(out))
		}
	}
}

func TestValidate(t *testing.T) {
	ex := examples(t)
	code, out, errs := run("target", "validate", "-c", filepath.Join(ex, "targets/lab.yaml"),
		"--app-config", filepath.Join(ex, "config.lab.yaml"))
	if code != cli.ExitOK {
		t.Fatalf("lab validate: %s %s", out, errs)
	}
	code, out, _ = run("target", "validate", "-c", filepath.Join(ex, "targets/example-staging.yaml"))
	if code != cli.ExitFailed || !strings.Contains(out, "DNS TXT") {
		t.Fatalf("public target without DNS must fail: %d %s", code, out)
	}
}

func TestScopeCheck(t *testing.T) {
	code, out, errs := run("scope", "check", "-c", filepath.Join(examples(t), "targets/example-staging.yaml"),
		"https://app.staging.example.test/", "https://evil.example.com/")
	if code != cli.ExitOK {
		t.Fatal(errs)
	}
	var res []struct{ Allowed bool }
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res) != 2 || !res[0].Allowed || res[1].Allowed {
		t.Fatalf("%s", out)
	}
}

func TestUsageErrors(t *testing.T) {
	if code, _, _ := run(); code != cli.ExitUsage {
		t.Error("no args must be a usage error")
	}
	if code, _, _ := run("target", "nope"); code != cli.ExitUsage {
		t.Error("unknown command must be a usage error")
	}
	if code, _, _ := run("target", "scope-hash"); code != cli.ExitUsage {
		t.Error("missing -c must be a usage error")
	}
}

func TestDBInit(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	_ = os.WriteFile(cfg, []byte("storage: {database_url: \"sqlite:///"+filepath.Join(dir, "x.db")+"\"}\n"), 0o600)
	if code, _, errs := run("db", "init", "--app-config", cfg); code != cli.ExitOK {
		t.Fatal(errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "x.db")); err != nil {
		t.Fatal(err)
	}
}

func tempConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("storage: {database_url: \"sqlite:///"+filepath.Join(dir, "x.db")+"\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// Design §13.2 documents "--config"; "-c" is the short form used in the README.
func TestConfigFlagForms(t *testing.T) {
	path := filepath.Join(examples(t), "targets/lab.yaml")
	_, long, errs := run("target", "scope-hash", "--config", path)
	_, short, _ := run("target", "scope-hash", "-c", path)
	if long == "" || long != short {
		t.Fatalf("--config and -c must be equivalent: %q %q %s", long, short, errs)
	}
}

func TestTargetAddAndPersistentDNSToken(t *testing.T) {
	cfg := tempConfig(t)
	tgt := filepath.Join(examples(t), "targets/example-staging.yaml")

	if code, _, errs := run("target", "dns-token", "--config", tgt, "--app-config", cfg); code != cli.ExitUsage || !strings.Contains(errs, "target add") {
		t.Fatalf("dns-token before target add must fail with guidance: %d %s", code, errs)
	}
	code, out, errs := run("target", "add", "--config", tgt, "--app-config", cfg)
	if code != cli.ExitOK || !strings.Contains(out, `"verification_status": "pending"`) {
		t.Fatalf("target add: %d %s %s", code, out, errs)
	}

	type tokenOut struct {
		Token       string `json:"token"`
		ScopeHash   string `json:"scope_hash"`
		NewlyIssued bool   `json:"newly_issued"`
		Records     []struct{ Name, Type, Value string }
	}
	var first, second tokenOut
	_, out, _ = run("target", "dns-token", "--config", tgt, "--app-config", cfg)
	if err := json.Unmarshal([]byte(out), &first); err != nil {
		t.Fatal(err)
	}
	_, out, _ = run("target", "dns-token", "--config", tgt, "--app-config", cfg)
	_ = json.Unmarshal([]byte(out), &second)
	if first.Token == "" || !first.NewlyIssued || second.NewlyIssued || first.Token != second.Token {
		t.Fatalf("token must be issued once and then reused: %+v %+v", first, second)
	}
	if len(first.Records) != 1 || first.Records[0].Name != "_agentredteam-verify.staging.example.test" ||
		first.Records[0].Value != "agentredteam-verify="+first.Token {
		t.Fatalf("records: %+v", first.Records)
	}

	// validate picks the stored token up; with fewer than two resolvers it still fails closed, and
	// the failure is about resolvers, not about a missing token.
	code, out, _ = run("target", "validate", "--config", tgt, "--app-config", cfg, "--resolver", "192.0.2.53")
	if code != cli.ExitFailed || !strings.Contains(out, "at least 2 distinct resolvers") || strings.Contains(out, "has not been issued") {
		t.Fatalf("validate with one resolver: %d %s", code, out)
	}
}

func TestValidateDoesNotCreateDatabase(t *testing.T) {
	cfg := tempConfig(t)
	run("target", "validate", "--config", filepath.Join(examples(t), "targets/example-staging.yaml"), "--app-config", cfg)
	if _, err := os.Stat(filepath.Join(filepath.Dir(cfg), "x.db")); err == nil {
		t.Fatal("validate must not create the database as a side effect")
	}
}
